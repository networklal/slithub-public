// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	policy_model "gitea.dev/models/slithub/policy"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	slithub_secretbypass "gitea.dev/modules/slithub/secretbypass" // slithub: BR-CR-07-020
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	gitea_context "gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionGitHookSet         = audit_model.Define("git_hook_set", "Set a global Git hook.")
	ActionGitHookDelete      = audit_model.Define("git_hook_delete", "Deleted a global Git hook.")
	ActionGitHookWouldReject = audit_model.Define("git_hook_would_reject", "A global Git hook in testing mode would have rejected a push.")
)

var hookNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// errHooksDisabled answers every hook write while [security] DISABLE_GIT_HOOKS is true (D6).
var errHooksDisabled = util.ErrorWrap(util.ErrPermissionDenied, "content: rule security.disable_git_hooks: Git hooks are disabled on this instance")

func requireAdmin(doer *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	return nil
}

func unprocessable(format string, args ...any) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, format, args...)
}

func instance() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

func toAPIGitHook(ctx context.Context, h *policy_model.GitHook) *structs.SlithubGitHook {
	name := user_model.NewGhostUser().Name
	if u, err := user_model.GetUserByID(ctx, h.UpdatedBy); err == nil {
		name = u.Name
	}
	return &structs.SlithubGitHook{
		Type: h.HookType, Name: h.Name, Content: h.Content, Mode: h.Mode,
		UpdatedBy: name, UpdatedAt: h.UpdatedUnix.AsTime().UTC(),
	}
}

func auditHook(h *policy_model.GitHook) any {
	if h == nil {
		return nil
	}
	sum := sha256.Sum256([]byte(h.Content))
	return map[string]any{
		"type": h.HookType, "name": h.Name, "mode": h.Mode,
		"content_sha256": hex.EncodeToString(sum[:]), "content_bytes": len(h.Content),
	}
}

// ListGitHooks lists the global hooks sorted by type then name; site administrators only.
func ListGitHooks(ctx context.Context, doer *user_model.User, opts db.ListOptions) ([]*structs.SlithubGitHook, int64, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, 0, err
	}
	hooks, n, err := policy_model.ListGitHooks(ctx, opts)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*structs.SlithubGitHook, 0, len(hooks))
	for _, h := range hooks {
		res = append(res, toAPIGitHook(ctx, h))
	}
	return res, n, nil
}

func getHook(ctx context.Context, hookType, name string) (*policy_model.GitHook, error) {
	h, err := policy_model.GetGitHook(ctx, hookType, name)
	if err != nil {
		return nil, err
	}
	if h == nil {
		return nil, util.ErrorWrap(util.ErrNotExist, "global hook %s/%s does not exist", hookType, name)
	}
	return h, nil
}

// GetGitHook returns one global hook; site administrators only.
func GetGitHook(ctx context.Context, doer *user_model.User, hookType, name string) (*structs.SlithubGitHook, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, err
	}
	h, err := getHook(ctx, hookType, name)
	if err != nil {
		return nil, err
	}
	return toAPIGitHook(ctx, h), nil
}

func validateHook(hookType, name, content, mode string) error {
	if !slices.Contains(policy_model.HookTypes, hookType) {
		return unprocessable("type: rule hook_type: must be pre-receive, update or post-receive")
	}
	if !hookNameRe.MatchString(name) {
		return unprocessable("name: rule format: must start with a letter or digit and hold only letters, digits, '_', '.' and '-'")
	}
	if n := registry.Int(registry.KeyHooksNameMaxLength, instance()); int64(len(name)) > n {
		return unprocessable("name: rule %s: must be at most %d characters", registry.KeyHooksNameMaxLength, n)
	}
	if n := registry.Int(registry.KeyHooksContentMaxBytes, instance()); int64(len(content)) > n {
		return unprocessable("content: rule %s: must be at most %d bytes", registry.KeyHooksContentMaxBytes, n)
	}
	if !slices.Contains(policy_model.HookModes, mode) {
		return unprocessable("mode: rule mode: must be enforce, testing or disabled")
	}
	return nil
}

// PutGitHook creates or replaces the global hook (hookType, name) and records git_hook_set (BR-ADMIN-03-011).
func PutGitHook(ctx context.Context, doer *user_model.User, hookType, name, content, mode string) (*structs.SlithubGitHook, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, err
	}
	if setting.DisableGitHooks {
		return nil, errHooksDisabled
	}
	content = strings.ReplaceAll(content, "\r\n", "\n") // browsers send CRLF; a "#!/bin/sh\r" line cannot run
	if err := validateHook(hookType, name, content, mode); err != nil {
		return nil, err
	}
	next := &policy_model.GitHook{
		HookType: hookType, Name: name, Content: content, Mode: mode,
		UpdatedBy: doer.ID, UpdatedUnix: timeutil.TimeStampNow(),
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := policy_model.GetGitHook(ctx, hookType, name)
		if err != nil {
			return err
		}
		if err := policy_model.SaveGitHook(ctx, next); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGitHookSet, audit.ScopeSystem(), auditHook(cur), auditHook(next))
	})
	if err != nil {
		return nil, err
	}
	return toAPIGitHook(ctx, next), nil
}

// DeleteGitHook removes a global hook and records git_hook_delete.
func DeleteGitHook(ctx context.Context, doer *user_model.User, hookType, name string) error {
	if err := requireAdmin(doer); err != nil {
		return err
	}
	if setting.DisableGitHooks {
		return errHooksDisabled
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := getHook(ctx, hookType, name)
		if err != nil {
			return err
		}
		if err := policy_model.DeleteGitHook(ctx, cur.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGitHookDelete, audit.ScopeSystem(), auditHook(cur), nil)
	})
}

// hookEnv is the whole environment of a global hook: no secret, no GITEA_* variable, no app.ini path (D8).
func hookEnv(repo *repo_model.Repository, opts *private.HookOptions) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_DIR=" + gitrepo.RepoLocalPath(repo),
		"SLITHUB_USER_NAME=" + opts.UserName,
		"SLITHUB_USER_ID=" + strconv.FormatInt(opts.UserID, 10),
		"SLITHUB_REPO_PATH=" + repo.FullName(),
	}
	for k, v := range map[string]string{
		private.GitObjectDirectory:              opts.GitObjectDirectory,
		private.GitAlternativeObjectDirectories: opts.GitAlternativeObjectDirectories,
		private.GitQuarantinePath:               opts.GitQuarantinePath,
	} {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	keys := make([]string, 0, len(opts.GitPushOptions))
	for k := range opts.GitPushOptions {
		if k == slithub_secretbypass.PushOptionKey {
			continue // slithub: BR-CR-07-020
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env = append(env, "SLITHUB_PUSH_OPTION_COUNT="+strconv.Itoa(len(keys)))
	for i, k := range keys {
		opt := k
		if v := opts.GitPushOptions[k]; v != "" {
			opt += "=" + v
		}
		env = append(env, "SLITHUB_PUSH_OPTION_"+strconv.Itoa(i)+"="+opt)
	}
	return env
}

type hookResult struct {
	exitCode int
	timedOut bool
	output   string
}

func (r hookResult) failed() bool { return r.exitCode != 0 || r.timedOut }

// startRetries bounds the retries of a start refused with ETXTBSY (a parallel fork still held the script open).
const startRetries = 3

// runHook runs one hook script from a 0700 temporary file in the repository directory until deadline (D8).
func runHook(ctx context.Context, deadline time.Time, h *policy_model.GitHook, dir string, env, args []string, stdin string) hookResult {
	f, err := os.CreateTemp("", "slithub-hook-*")
	if err != nil {
		return hookResult{exitCode: -1, output: "cannot write hook script"}
	}
	defer os.Remove(f.Name())
	_, werr := f.WriteString(h.Content)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Chmod(f.Name(), 0o700) != nil {
		return hookResult{exitCode: -1, output: "cannot write hook script"}
	}

	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var out bytes.Buffer
	for attempt := 0; ; attempt++ {
		out.Reset()
		cmd := exec.CommandContext(dctx, f.Name(), args...)
		cmd.Dir, cmd.Env = dir, env
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.WaitDelay = time.Duration(registry.Int(registry.KeyHooksKillWaitSeconds, instance())) * time.Second
		err = cmd.Run()
		if !errors.Is(err, syscall.ETXTBSY) || attempt >= startRetries {
			break
		}
		time.Sleep(time.Duration(attempt+1) * time.Millisecond)
	}
	res := hookResult{output: cut(out.String())}
	if errors.Is(dctx.Err(), context.DeadlineExceeded) {
		res.timedOut, res.exitCode = true, -1
		return res
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.exitCode = exitErr.ExitCode()
	default:
		res.exitCode = -1
		// the error names the temporary script path: log it, show the pusher and the audit event a stable text
		log.Error("slithub global hook %s/%s: start: %v", h.HookType, h.Name, err)
		res.output = cut(res.output + "cannot run hook")
	}
	return res
}

func cut(s string) string {
	if n := int(registry.Int(registry.KeyHooksOutputMaxBytes, instance())); len(s) > n {
		return s[:n]
	}
	return s
}

func timeout() time.Duration {
	return time.Duration(registry.Int(registry.KeyHooksPreReceiveTimeoutSecs, instance())) * time.Second
}

// refusal returns the text shown to the pusher for a failed enforce hook (D7, D8).
func refusal(h *policy_model.GitHook, r hookResult) string {
	if r.timedOut {
		return fmt.Sprintf("Push refused: global hook %s/%s timed out after %d seconds (rule %s)",
			h.HookType, h.Name, int64(timeout()/time.Second), registry.KeyHooksPreReceiveTimeoutSecs)
	}
	return fmt.Sprintf("Push refused by global hook %s/%s:\n%s", h.HookType, h.Name, r.output)
}

// recordWouldReject writes git_hook_would_reject for a failed testing hook; a failure is only logged (011 #3).
func recordWouldReject(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, h *policy_model.GitHook, ref string, r hookResult) {
	after := map[string]any{
		"hook": h.HookType + "/" + h.Name, "ref": ref, "exit_code": r.exitCode, "timed_out": r.timedOut, "output": r.output,
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionGitHookWouldReject, audit.ScopeFromRepository(repo), nil, after)
	})
	if err != nil {
		log.Error("slithub global hook %s/%s: record would-reject: %v", h.HookType, h.Name, err)
	}
}

// RefusePush runs the size cap (D4) and then the global pre-receive and update hooks (D7, D8) for one
// HookPreReceive call; it returns true when it wrote the answer (BR-ADMIN-03-002, BR-ADMIN-03-011).
func RefusePush(ctx *gitea_context.PrivateContext, opts *private.HookOptions) bool {
	repo := ctx.Repo.Repository
	msg, err := CheckRepoSize(ctx, repo, opts)
	if err != nil {
		ctx.PrivateInternalErrorf("repository size: %v", err)
		return true
	}
	if msg != "" {
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s", msg)
		return true
	}
	if setting.DisableGitHooks || opts.IsWiki || len(opts.RefFullNames) == 0 {
		return false
	}
	pre, err := policy_model.RunnableGitHooks(ctx, policy_model.HookPreReceive)
	if err != nil {
		ctx.PrivateInternalErrorf("global hooks: %v", err)
		return true
	}
	upd, err := policy_model.RunnableGitHooks(ctx, policy_model.HookUpdate)
	if err != nil {
		ctx.PrivateInternalErrorf("global hooks: %v", err)
		return true
	}
	if len(pre) == 0 && len(upd) == 0 {
		return false
	}

	env, dir := hookEnv(repo, opts), gitrepo.RepoLocalPath(repo)
	var stdin strings.Builder
	for i := range opts.RefFullNames {
		fmt.Fprintf(&stdin, "%s %s %s\n", opts.OldCommitIDs[i], opts.NewCommitIDs[i], opts.RefFullNames[i])
	}
	deadline := time.Now().Add(timeout())
	// outcome handles one run: true when it refused the push.
	outcome := func(h *policy_model.GitHook, ref string, r hookResult) bool {
		if !r.failed() {
			return false
		}
		if h.Mode == policy_model.ModeEnforce {
			ctx.PrivateUserErrorf(http.StatusForbidden, "%s", refusal(h, r))
			return true
		}
		recordWouldReject(ctx, ctx.Doer, repo, h, ref, r)
		return false
	}
	first := opts.RefFullNames[0].String()
	for _, h := range pre {
		if outcome(h, first, runHook(ctx, deadline, h, dir, env, nil, stdin.String())) {
			return true
		}
	}
	for _, h := range upd {
		for i, ref := range opts.RefFullNames {
			args := []string{ref.String(), opts.OldCommitIDs[i], opts.NewCommitIDs[i]}
			if outcome(h, ref.String(), runHook(ctx, deadline, h, dir, env, args, "")) {
				return true
			}
		}
	}
	return false
}

// postReceiveOutputKey holds the output lines of the global post-receive hooks of one request.
const postReceiveOutputKey = "slithub.post_receive_output"

// PostReceiveOutput is the output of the global post-receive hooks RunPostReceive ran for this request; the hook
// command prints it on the pusher's stderr (BR-ADMIN-03-011: a global hook runs, and is seen to run, for every
// repository).
func PostReceiveOutput(ctx *gitea_context.PrivateContext) []string {
	out, _ := ctx.Data[postReceiveOutputKey].([]string)
	return out
}

// RunPostReceive runs the global post-receive hooks after the refs moved, with their own deadline; a failure is
// only logged (D7) and each hook's output is kept for PostReceiveOutput.
func RunPostReceive(ctx *gitea_context.PrivateContext, opts *private.HookOptions) {
	if setting.DisableGitHooks || opts.IsWiki || len(opts.RefFullNames) == 0 {
		return
	}
	hooks, err := policy_model.RunnableGitHooks(ctx, policy_model.HookPostReceive)
	if err != nil {
		log.Error("slithub global post-receive hooks: %v", err)
		return
	}
	if len(hooks) == 0 {
		return
	}
	repo := ctx.Repo.Repository
	var stdin strings.Builder
	for i := range opts.RefFullNames {
		fmt.Fprintf(&stdin, "%s %s %s\n", opts.OldCommitIDs[i], opts.NewCommitIDs[i], opts.RefFullNames[i])
	}
	deadline := time.Now().Add(timeout())
	for _, h := range hooks {
		r := runHook(ctx, deadline, h, gitrepo.RepoLocalPath(repo), hookEnv(repo, opts), nil, stdin.String())
		if r.failed() {
			log.Warn("slithub global hook post-receive/%s on %s: exit %d, timed out %t", h.Name, repo.FullName(), r.exitCode, r.timedOut)
		}
		if o := strings.TrimRight(r.output, "\n"); o != "" {
			out, _ := ctx.Data[postReceiveOutputKey].([]string)
			ctx.Data[postReceiveOutputKey] = append(out, strings.Split(o, "\n")...)
		}
	}
}
