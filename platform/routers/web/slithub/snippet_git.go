// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

// The Git smart-HTTP transport of snippets (contract W18-COLLAB03b D9, BR-COLLAB-03-023). It copies the parts it
// needs of routers/web/repo/githttp.go, which imports this package and so cannot be imported here.

import (
	"compress/gzip"
	stdctx "context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	auth_model "gitea.dev/models/auth"
	snippet_model "gitea.dev/models/slithub/snippet"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/httplib"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_snippet "gitea.dev/services/slithub/snippet"
)

// Swapped by tests.
var (
	snippetRefTips = slithub_snippet.RefTips
	snippetScanNew = slithub_snippet.ScanNew
)

const (
	snippetUploadPack  = "upload-pack"
	snippetReceivePack = "receive-pack"
)

// getRestriction is swapped by tests.
var getRestriction = tokenscope.GetRestriction

func snippetGitError(ctx *context.Context, err error) {
	refused, ok := errors.AsType[*slithub_snippet.Refused](err)
	if !ok {
		log.Error("slithub snippet git: %v", err)
		ctx.PlainText(http.StatusInternalServerError, "Internal Server Error")
		return
	}
	ctx.PlainText(refused.Status, refused.Text)
}

// snippetGitSlug is the slug of the path without one .git; ok false means it has answered 404.
func snippetGitSlug(ctx *context.Context) (string, bool) {
	slug := strings.TrimSuffix(ctx.PathParam("slug"), ".git")
	if !snippet_model.ValidSlug(slug) {
		snippetGitError(ctx, slithub_snippet.ErrNotFound)
		return "", false
	}
	return slug, true
}

// snippetGitPrepare runs the eight checks of D9, each before any Git process and before the body is read. A nil
// snippet means it has answered.
func snippetGitPrepare(ctx *context.Context, push bool) (*snippet_model.Snippet, *user_model.User) {
	slug, ok := snippetGitSlug(ctx) // 1
	if !ok {
		return nil, nil
	}
	if !ctx.IsSigned { // 2
		AskGitSignIn(ctx)
		return nil, nil
	}

	var scope *auth_model.AccessTokenScope
	v, hasScope := ctx.Data["ApiTokenScope"]
	if hasScope {
		typed, isScope := v.(auth_model.AccessTokenScope)
		if !isScope { // fail closed
			snippetGitError(ctx, slithub_snippet.ErrTokenScope)
			return nil, nil
		}
		scope = &typed
	}
	s, err := snippet_model.GetBySlug(ctx, slug)
	if err != nil {
		if s = nil; !errors.Is(err, util.ErrNotExist) {
			snippetGitError(ctx, err)
			return nil, nil
		}
	}
	if err := slithub_snippet.GitAccess(ctx, ctx.Doer, scope, ctx.IsBasicAuth && !hasScope, s, push); err != nil { // 3 to 5
		snippetGitError(ctx, err)
		return nil, nil
	}
	if id, checked := tokenscope.CheckedCredential(ctx.Data); checked && id > 0 { // 6
		r, err := getRestriction(ctx, id)
		if err != nil {
			snippetGitError(ctx, err)
			return nil, nil
		}
		if r != nil && len(r.RepoIDs) > 0 { // a snippet is no selected repository (RS-27)
			snippetGitError(ctx, slithub_snippet.ErrNotFound)
			return nil, nil
		}
	}
	owner, err := user_model.GetUserByID(ctx, s.OwnerID)
	if err != nil {
		snippetGitError(ctx, err)
		return nil, nil
	}
	if RefuseGitToken(ctx, owner, nil, !push) || ctx.Written() { // 7
		return nil, nil
	}
	if RefuseGitSSO(ctx, owner, nil) || ctx.Written() {
		return nil, nil
	}
	if push { // 8
		if err := slithub_snippet.CheckPush(ctx.Doer, s); err != nil {
			snippetGitError(ctx, err)
			return nil, nil
		}
	}
	return s, owner
}

// copy of githttp.go safeGitProtocolHeader, prepareGitCmdEnvs and prepareGitCmdWithAllowedService (:349-377)
var safeSnippetGitProtocol = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[0-9a-zA-Z]+=[0-9a-zA-Z]+(:[0-9a-zA-Z]+=[0-9a-zA-Z]+)*$`)
})

func snippetGitEnvs(ctx *context.Context) []string {
	envs := os.Environ()
	if protocol := ctx.Req.Header.Get("Git-Protocol"); protocol != "" && safeSnippetGitProtocol().MatchString(protocol) {
		envs = append(envs, "GIT_PROTOCOL="+protocol)
	}
	return envs
}

func snippetGitCommand(service string) *gitcmd.Command {
	if service == snippetReceivePack {
		return gitcmd.NewCommand(snippetReceivePack)
	}
	return gitcmd.NewCommand(snippetUploadPack)
}

// snippetGitRPC is the smart-HTTP branch of githttp.go serviceRPC (:379-433).
func snippetGitRPC(ctx *context.Context, service string) {
	defer ctx.Req.Body.Close()
	s, _ := snippetGitPrepare(ctx, service == snippetReceivePack)
	if s == nil {
		return
	}
	if ctx.Req.Header.Get("Content-Type") != fmt.Sprintf("application/x-git-%s-request", service) {
		ctx.Resp.WriteHeader(http.StatusBadRequest)
		return
	}
	cmd := snippetGitCommand(service)
	var before []string // the ref tips of a push, so that only its commits are scanned (BR-COLLAB-03-029)
	if service == snippetReceivePack {
		limit, err := slithub_snippet.PushLimit(s)
		if err != nil {
			log.Error("slithub snippet git: size of snippet %d: %v", s.ID, err)
			ctx.PlainText(http.StatusInternalServerError, "Internal Server Error")
			return
		}
		// unpackLimit keeps the pack as it came: a small pack of deltas unpacked into single files grows many times
		cmd.AddConfig("receive.maxInputSize", limit).AddConfig("receive.unpackLimit", "1") // BR-COLLAB-03-023
		if before, err = snippetRefTips(ctx, s); err != nil {                              // fail closed: no content arrives unscanned
			log.Error("snippet secret scan: snippet %d: %v", s.ID, err)
			ctx.PlainText(http.StatusInternalServerError, "Snippet scan unavailable")
			return
		}
	}
	ctx.Resp.Header().Set("Content-Type", fmt.Sprintf("application/x-git-%s-result", service))

	reqBody := ctx.Req.Body
	if ctx.Req.Header.Get("Content-Encoding") == "gzip" {
		var err error
		reqBody, err = gzip.NewReader(reqBody)
		if err != nil {
			ctx.Resp.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	repo := snippet_model.StorageRepo(s.ID)
	err := cmd.AddArguments("--stateless-rpc", ".").
		WithRepo(repo).WithEnv(snippetGitEnvs(ctx)).
		WithStdinCopy(reqBody).
		WithStdoutCopy(ctx.Resp).
		RunWithStderr(ctx)
	if err != nil && !gitcmd.IsErrorCanceledOrKilled(err) && !httplib.IsClientOrNetworkError(ctx, err) {
		log.Error("Fail to serve RPC(%s) for snippet %d: %v", service, s.ID, err)
	}
	if service == snippetReceivePack { // a dropped connection must not cancel the scan
		if err := snippetScanNew(stdctx.WithoutCancel(ctx), ctx.Doer, s, before); err != nil {
			log.Error("snippet secret scan: snippet %d: %v", s.ID, err)
		}
		// Git stops reading at the size limit; with an unread body the server closes before the client read why.
		// Behind the scan: a slow client must not hold back the scan of an accepted push.
		_, _ = io.Copy(io.Discard, ctx.Req.Body)
	}
}

// SnippetGitUploadPack serves clone and fetch.
func SnippetGitUploadPack(ctx *context.Context) { snippetGitRPC(ctx, snippetUploadPack) }

// SnippetGitReceivePack serves push.
func SnippetGitReceivePack(ctx *context.Context) { snippetGitRPC(ctx, snippetReceivePack) }

// SnippetGitInfoRefs is the service branch of githttp.go GetInfoRefs (:473-533); dumb HTTP is not served.
func SnippetGitInfoRefs(ctx *context.Context) {
	if _, ok := snippetGitSlug(ctx); !ok {
		return
	}
	service, ok := strings.CutPrefix(ctx.FormString("service"), "git-")
	if !ok || (service != snippetUploadPack && service != snippetReceivePack) {
		ctx.PlainText(http.StatusBadRequest, "Bad Request")
		return
	}
	s, owner := snippetGitPrepare(ctx, service == snippetReceivePack)
	if s == nil {
		return
	}
	ctx.Resp.Header().Set("Expires", "Fri, 01 Jan 1980 00:00:00 GMT")
	ctx.Resp.Header().Set("Pragma", "no-cache")
	ctx.Resp.Header().Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
	ctx.Resp.Header().Set("Content-Type", fmt.Sprintf("application/x-git-%s-advertisement", service))

	refs, _, err := snippetGitCommand(service).AddArguments("--stateless-rpc", "--advertise-refs", ".").
		WithEnv(snippetGitEnvs(ctx)).WithRepo(snippet_model.StorageRepo(s.ID)).RunStdBytes(ctx)
	if err != nil {
		snippetGitError(ctx, err)
		return
	}
	RecordSnippetGitHTTP(ctx, owner, s.Slug, service)
	ctx.Resp.WriteHeader(http.StatusOK)
	_ = snippetPktLineText(ctx.Resp, "# service=git-"+service)
	_, _ = io.WriteString(ctx.Resp, "0000")
	_, _ = ctx.Resp.Write(refs)
}

// copy of githttp.go pktLineWriteText
func snippetPktLineText(w io.Writer, str string) error {
	prefix := strconv.FormatInt(int64(len(str)+4+1), 16)
	if len(prefix)%4 != 0 {
		prefix = "0000" + prefix
		prefix = prefix[len(prefix)-4:]
	}
	_, err := io.WriteString(w, prefix+str+"\n")
	return err
}
