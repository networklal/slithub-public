// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepoDeletionRoutes (contract S18 6(b)): token scope, soft delete, hiding, listing, restore and the
// administrator guard through the real router. Fixtures: user2 owns org3, org3/repo3 has ID 3.
func rawCall(t *testing.T, r *web.Router, token, method, path, body string) *httptest.ResponseRecorder {
	return call(t, r, token, method, path, body)
}

func TestRepoDeletionRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })

	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	readTok := newToken(t, owner.ID, auth_model.AccessTokenScopeReadRepository)
	allTok := newToken(t, owner.ID, auth_model.AccessTokenScopeAll)
	// mounted as in routers/init.go: the pending allow-list matches the production path /api/v1/repos/...
	r := web.NewRouter()
	r.Mount("/api/v1", apiv1.Routes())
	call := func(t *testing.T, r *web.Router, token, method, path, body string) *httptest.ResponseRecorder {
		return rawCall(t, r, token, method, "/api/v1"+path, body)
	}
	pending := func() bool {
		ok, err := slithub_repodeletion_model.IsPending(t.Context(), 3)
		require.NoError(t, err)
		return ok
	}

	resp := call(t, r, allTok, "DELETE", "/repos/org3/repo3", "")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	require.True(t, pending())
	// the owner reads the pending repository (archived in memory); a stranger and the ID route get 404 (L2)
	resp = call(t, r, allTok, "GET", "/repos/org3/repo3", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"archived":true`)
	assert.Equal(t, http.StatusNotFound, call(t, r, newToken(t, 4, auth_model.AccessTokenScopeAll), "GET", "/repos/org3/repo3", "").Code)
	assert.Equal(t, http.StatusNotFound, call(t, r, allTok, "GET", "/repositories/3", "").Code)
	// BR-REPO-01-028 (A-379 5): a token with read:repository only is refused by scope on the restore by name
	resp = call(t, r, readTok, "POST", "/repos/org3/repo3/restore", "")
	assert.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	require.True(t, pending())

	resp = call(t, r, allTok, "GET", "/orgs/org3/repo_deletions", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var list []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	require.Len(t, list, 1)
	assert.Equal(t, "org3/repo3", list[0]["full_name"])
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"))

	// access checks (A-19): a token without the scope gets 403 on each list; a non-owner sees neither the
	// organisation list nor the row; a non-administrator gets 403 on the administrator list.
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 24, DeletedBy: 1, DeletedUnix: 1, DueUnix: 2})) // org17/big_test_private_4
	assert.Equal(t, http.StatusForbidden, call(t, r, readTok, "GET", "/user/repo_deletions", "").Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, readTok, "GET", "/orgs/org3/repo_deletions", "").Code)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: admin.ID})) // the F6 administrator guard passes
	resp = call(t, r, newToken(t, admin.ID, auth_model.AccessTokenScopeReadRepository), "GET", "/admin/repo_deletions", "")
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "token does not have at least one of required scope")
	resp = call(t, r, allTok, "GET", "/admin/repo_deletions", "")
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.NotContains(t, resp.Body.String(), "two-factor")
	user4Tok := newToken(t, 4, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusNotFound, call(t, r, user4Tok, "GET", "/orgs/org3/repo_deletions", "").Code)
	assert.Equal(t, http.StatusNotFound, call(t, r, user4Tok, "POST", "/repo_deletions/3/restore", "").Code)
	assert.True(t, pending())
	resp = call(t, r, newToken(t, admin.ID, auth_model.AccessTokenScopeAll), "GET", "/admin/repo_deletions", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "2", resp.Header().Get("X-Total-Count"))
	resp = call(t, r, allTok, "GET", "/orgs/org3/repo_deletions", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count")) // no row of org17

	assert.Equal(t, http.StatusForbidden, call(t, r, readTok, "POST", "/repo_deletions/3/restore", "").Code)
	assert.True(t, pending())
	assert.Equal(t, http.StatusForbidden, call(t, r, allTok, "DELETE", "/admin/repo_deletions/3", "").Code)
	assert.True(t, pending())

	resp = call(t, r, allTok, "POST", "/repo_deletions/3/restore", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.False(t, pending())
	assert.Equal(t, http.StatusOK, call(t, r, allTok, "GET", "/repos/org3/repo3", "").Code)
	assert.Equal(t, http.StatusNotFound, call(t, r, allTok, "POST", "/repo_deletions/3/restore", "").Code)
}

// TestRestoreByIDAppliesSSO (H12): the restore by ID applies the SSO gate the restore by name gets from repoAssignment,
// after the owner check: an org owner without an authorized credential is refused with the rule text, one with an
// authorized token restores, and a caller who is not an owner gets the plain 404 either way.
func TestRestoreByIDAppliesSSO(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 86400}))
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, 3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
		slithub_ssoenforce_model.ResetCache()
	})
	ownerTok := &auth_model.AccessToken{UID: 2, Name: "h12", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(ctx, ownerTok))
	strangerTok := newToken(t, 4, auth_model.AccessTokenScopeAll)
	r := web.NewRouter()
	r.Mount("/api/v1", apiv1.Routes())
	restore := func(tok string) *httptest.ResponseRecorder {
		return rawCall(t, r, tok, "POST", "/api/v1/repo_deletions/3/restore", "")
	}
	pending := func() bool {
		ok, err := slithub_repodeletion_model.IsPending(t.Context(), 3)
		require.NoError(t, err)
		return ok
	}

	resp := restore(ownerTok.Token)
	assert.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "rule sso_enforce")
	assert.True(t, pending())
	resp = restore(strangerTok)
	assert.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
	assert.NotContains(t, resp.Body.String(), "sso")
	assert.True(t, pending())

	// control: the owner's token is authorized for the organisation
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: 3, UserID: 2, Kind: slithub_ssoenforce_model.KindToken, CredentialID: ownerTok.ID, CreatedBy: 2})
	require.NoError(t, err)
	resp = restore(ownerTok.Token)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.False(t, pending())
}

// TestRestoreByIDRefusesAuditorWrite: the restore by ID applies the auditor read-only refusal the restore by name gets
// from repoAssignment, after the owner check. An owner always holds a base permission, so the class check can only
// answer true for an owner when the permission lookup fails (it fails closed): the test makes it fail by renaming the
// collaboration table away. As auditor the owner is refused with 403 and the row stays; without the class the same call
// restores (the table is back).
func TestRestoreByIDRefusesAuditorWrite(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 86400}))
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 2, true))
	t.Cleanup(func() { require.NoError(t, slithub_userclass_model.SetAuditorRow(context.Background(), 2, false)) })
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	r := web.NewRouter()
	r.Mount("/api/v1", apiv1.Routes())
	pending := func() bool {
		ok, err := slithub_repodeletion_model.IsPending(t.Context(), 1)
		require.NoError(t, err)
		return ok
	}

	hidden := true
	rename := func(from, to string) {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE " + from + " RENAME TO " + to)
		require.NoError(t, err)
	}
	rename("collaboration", "collaboration_hidden")
	t.Cleanup(func() {
		if hidden {
			rename("collaboration_hidden", "collaboration")
		}
	})
	resp := rawCall(t, r, tok, "POST", "/api/v1/repo_deletions/1/restore", "")
	assert.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "auditors have read-only access")
	assert.True(t, pending())

	// control: the same owner without the auditor class restores
	rename("collaboration_hidden", "collaboration")
	hidden = false
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 2, false))
	resp = rawCall(t, r, tok, "POST", "/api/v1/repo_deletions/1/restore", "")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.False(t, pending())
}
