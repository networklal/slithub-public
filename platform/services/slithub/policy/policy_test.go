// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	policy_model "gitea.dev/models/slithub/policy"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting), new(policy_model.GitHook)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Find(&es))
	return es
}

func pushOpts(newID string) *private.HookOptions {
	return &private.HookOptions{
		OldCommitIDs: []string{strings.Repeat("1", 40)},
		NewCommitIDs: []string{newID},
		RefFullNames: []git.RefName{git.RefNameFromBranch("main")},
		UserName:     "user2", UserID: 2,
	}
}

func TestCheckRepoSize(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	push := pushOpts(strings.Repeat("2", 40))

	msg, err := CheckRepoSize(ctx, repo, push) // cap 0: no limit
	require.NoError(t, err)
	assert.Empty(t, msg)

	require.NoError(t, db.Insert(ctx, &git_model.LFSMetaObject{Pointer: lfs.Pointer{Oid: strings.Repeat("a", 64), Size: 3 << 20}, RepositoryID: repo.ID}))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: repo.ID, Key: registry.KeyRepoMaxSizeMB, Value: int64(1)}})
	msg, err = CheckRepoSize(ctx, repo, push)
	require.NoError(t, err)
	assert.Contains(t, msg, "Push refused: repository user2/repo1 would be ")
	assert.Contains(t, msg, "over its size limit of 1 MiB (rule repo.max_size_mb)")

	msg, err = CheckRepoSize(ctx, repo, pushOpts(strings.Repeat("0", 40))) // deletions only
	require.NoError(t, err)
	assert.Empty(t, msg)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRepoMaxSizeMB, Value: int64(2)}})
	msg, err = CheckRepoSize(ctx, repo, push)
	require.NoError(t, err)
	assert.Contains(t, msg, "over its size limit of 2 MiB")
}

func refuse(t *testing.T, repo *repo_model.Repository) (bool, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockPrivateContext(t, "/")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx.Repo = &context.Repository{Repository: repo}
	return RefusePush(ctx, pushOpts(strings.Repeat("2", 40))), resp
}

func TestRefusePushGlobalHooks(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.DisableGitHooks, false)()
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	save := func(name, content, mode string) {
		require.NoError(t, policy_model.SaveGitHook(ctx, &policy_model.GitHook{HookType: policy_model.HookPreReceive, Name: name, Content: content, Mode: mode, UpdatedBy: 1}))
	}
	save("a", "#!/bin/sh\nexit 0\n", policy_model.ModeEnforce)
	save("b", "#!/bin/sh\necho NO-B >&2\nexit 1\n", policy_model.ModeEnforce)

	written, resp := refuse(t, repo)
	assert.True(t, written)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "Push refused by global hook pre-receive/b:")
	assert.Contains(t, resp.Body.String(), "NO-B")

	save("b", "#!/bin/sh\necho NO-B >&2\nexit 1\n", policy_model.ModeTesting)
	written, _ = refuse(t, repo)
	assert.False(t, written)
	assert.Len(t, events(t, ActionGitHookWouldReject), 1)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyHooksPreReceiveTimeoutSecs, Value: int64(1)}})
	save("b", "#!/bin/sh\nsleep 5\nexit 0\n", policy_model.ModeEnforce)
	start := time.Now()
	written, resp = refuse(t, repo)
	assert.True(t, written)
	assert.Contains(t, resp.Body.String(), "timed out after 1 seconds (rule hooks.pre_receive_timeout_seconds)")
	assert.Less(t, time.Since(start), 4*time.Second)

	defer test.MockVariableValue(&setting.DisableGitHooks, true)()
	written, _ = refuse(t, repo)
	assert.False(t, written)
}

func TestHookEnvironment(t *testing.T) {
	prepare(t)
	t.Setenv("GITEA_CUSTOM", "/secret/path")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	h := &policy_model.GitHook{HookType: policy_model.HookPreReceive, Name: "env", Content: "#!/bin/sh\nenv\nexit 3\n"}
	r := runHook(t.Context(), time.Now().Add(5*time.Second), h, t.TempDir(), hookEnv(repo, pushOpts("x")), nil, "")
	assert.Equal(t, 3, r.exitCode)
	assert.Contains(t, r.output, "SLITHUB_REPO_PATH=user2/repo1")
	assert.NotContains(t, r.output, "GITEA_")
}

func TestHookEnvOmitsSecretBypassReason(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	opts := pushOpts("x")
	opts.GitPushOptions = map[string]string{"secret-bypass-reason": "r1", "topic": "t"}
	env := hookEnv(repo, opts)
	for _, e := range env {
		assert.False(t, strings.Contains(e, "secret-bypass-reason") || strings.Contains(e, "r1"), "bypass reason in hook env")
	}
	assert.True(t, slices.Contains(env, "SLITHUB_PUSH_OPTION_COUNT=1"), "option count missing")
	assert.True(t, slices.Contains(env, "SLITHUB_PUSH_OPTION_0=topic=t"), "surviving option missing")
}

func TestPutGitHookPermission(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.DisableGitHooks, false)()
	ctx := t.Context()
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	_, err := PutGitHook(ctx, user, "pre-receive", "global", "x", "enforce")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Empty(t, events(t, ActionGitHookSet))

	_, err = PutGitHook(ctx, admin, "pre-receive", "bad name", "x", "enforce")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	_, err = PutGitHook(ctx, admin, "pre-receive", "global", "x", "loud")
	assert.ErrorContains(t, err, "mode: rule mode")

	h, err := PutGitHook(ctx, admin, "pre-receive", "global", "#!/bin/sh\r\nexit 0\r\n", "enforce")
	require.NoError(t, err)
	assert.Equal(t, "#!/bin/sh\nexit 0\n", h.Content)
	es := events(t, ActionGitHookSet)
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	assert.NotEmpty(t, md["after"].(map[string]any)["content_sha256"])
	assert.Nil(t, md["before"])

	require.NoError(t, DeleteGitHook(ctx, admin, "pre-receive", "global"))
	assert.ErrorIs(t, DeleteGitHook(ctx, admin, "pre-receive", "global"), util.ErrNotExist)

	defer test.MockVariableValue(&setting.DisableGitHooks, true)()
	_, err = PutGitHook(ctx, admin, "pre-receive", "global", "x", "enforce")
	assert.ErrorContains(t, err, "rule security.disable_git_hooks")
}

func TestCheckWebhookType(t *testing.T) {
	prepare(t)
	assert.NoError(t, CheckWebhookType("gitea", true))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyWebhookAllowedTypes, Value: "slack"}})
	assert.NoError(t, CheckWebhookType("slack", true))
	assert.NoError(t, CheckWebhookType("gitea", false))
	err := CheckWebhookType("gitea", true)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "type: rule webhook.allowed_types: integration gitea is not allowed on this instance")
}

func packageCtx(t *testing.T) (*context.Context, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockContext(t, "/api/packages/user2/npm/is-odd")
	ctx.Package = &context.Package{Owner: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})}
	return ctx, resp
}

func TestForwardPackageOff(t *testing.T) {
	prepare(t)
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("slithub egress:")
	ctx, _ := packageCtx(t)
	assert.False(t, ForwardPackage(ctx, "npm", "is-odd"))
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{false}, filtered)
}

func TestForwardPackageOn(t *testing.T) {
	prepare(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/is-odd" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"is-odd"}`))
	}))
	defer srv.Close()
	defer test.MockVariableValue(&setting.Security.AllowedHostList, "loopback")()
	on := []registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyPackagesNpmForwarding, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyPackagesNpmUpstream, Value: srv.URL},
	}
	registry.Replace(on) // egress.packages_enabled off
	ctx, _ := packageCtx(t)
	assert.False(t, ForwardPackage(ctx, "npm", "is-odd"))

	registry.Replace(append(on, registry.Value{ScopeKind: registry.ScopeInstance, Key: "egress.packages_enabled", Value: true}))
	ctx, resp := packageCtx(t)
	assert.True(t, ForwardPackage(ctx, "npm", "is-odd"))
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.JSONEq(t, `{"name":"is-odd"}`, resp.Body.String())
	assert.Equal(t, "nosniff", resp.Header().Get("X-Content-Type-Options"))
	ctx, _ = packageCtx(t)
	assert.False(t, ForwardPackage(ctx, "npm", "missing"))
	ctx, _ = packageCtx(t)
	assert.False(t, ForwardPackage(ctx, "npm", "a/../is-odd"), "dot segments are not forwarded")
}

func TestDotSegment(t *testing.T) {
	for _, p := range []string{"..", "a/../b", "a/./b", "/..", "a/..", `a\..\b`} {
		assert.True(t, dotSegment(p), p)
	}
	for _, p := range []string{"org/x/1.0/x-1.0.pom", "is-odd", "a..b/c", ".hidden/x", ""} {
		assert.False(t, dotSegment(p), p)
	}
}

func TestDotSegmentDecoded(t *testing.T) {
	for _, p := range []string{"%2e%2e/x", "%252e%252e/x", "a/..%2fb", "%zz"} {
		assert.True(t, dotSegment(p), p)
	}
	for _, p := range []string{"a/b.c", "a/%2e.txt"} {
		assert.False(t, dotSegment(p), p)
	}
}

func TestForwardContentTypeAllowlist(t *testing.T) {
	for _, c := range []struct {
		format, upstream, ct string
		sandbox              bool
	}{
		{"npm", "application/json; charset=UTF-8", "application/json; charset=UTF-8", false},
		{"npm", "text/html", "application/octet-stream", false},
		{"npm", "", "application/octet-stream", false},
		{"pypi", "Text/HTML; charset=utf-8", "text/html; charset=utf-8", true},
		{"pypi", "application/vnd.pypi.simple.v1+html", "application/vnd.pypi.simple.v1+html", true},
		{"pypi", "application/vnd.pypi.simple.v1+json", "application/vnd.pypi.simple.v1+json", false},
		{"pypi", "image/svg+xml", "application/octet-stream", false},
		{"maven", "application/java-archive", "application/java-archive", false},
		{"maven", "text/javascript", "application/octet-stream", false},
		{"other", "application/json", "application/octet-stream", false},
	} {
		ct, sandbox := forwardContentType(c.format, c.upstream)
		assert.Equal(t, c.ct, ct, c.format+" "+c.upstream)
		assert.Equal(t, c.sandbox, sandbox, c.format+" "+c.upstream)
	}
}

// X4-30 a maven XML answer is sandboxed or sent as an attachment (X8-16: sandboxed, inline).
func TestForwardContentTypeXMLSandboxed(t *testing.T) {
	for _, upstream := range []string{"application/xml; charset=utf-8", "text/xml", "application/atom+xml"} {
		_, sandbox := forwardContentType("maven", upstream)
		if upstream == "application/atom+xml" {
			assert.False(t, sandbox, "not an allowed maven type: octet-stream") // still no script runs as octet-stream
			continue
		}
		assert.True(t, sandbox, upstream)
	}

	prepare(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(`<metadata/>`))
	}))
	defer srv.Close()
	defer test.MockVariableValue(&setting.Security.AllowedHostList, "loopback")()
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyPackagesMavenForwarding, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyPackagesMavenUpstream, Value: srv.URL},
		{ScopeKind: registry.ScopeInstance, Key: "egress.packages_enabled", Value: true},
	})
	ctx, resp := packageCtx(t)
	require.True(t, ForwardPackage(ctx, "maven", "org/x/maven-metadata.xml"))
	assert.Equal(t, "sandbox", resp.Header().Get("Content-Security-Policy"))
	assert.Empty(t, resp.Header().Get("Content-Disposition"))
}
