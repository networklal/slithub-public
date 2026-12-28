// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminDeletedRepos (contract S18 6(b)): ?deleted=1 renders the pending rows; without it the upstream list runs.
func TestAdminDeletedRepos(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	ctx, _ := contexttest.MockContext(t, "/-/admin/repos")
	contexttest.LoadUser(t, ctx, 1)
	assert.False(t, AdminDeletedRepos(ctx))

	ctx, resp := contexttest.MockContext(t, "/-/admin/repos?deleted=1&q=repo3")
	contexttest.LoadUser(t, ctx, 1)
	require.True(t, AdminDeletedRepos(ctx))
	assert.Equal(t, http.StatusOK, resp.Code)
	rows := ctx.Data["SlithubDeletedRepos"].([]deletedRepoRow)
	require.Len(t, rows, 1)
	assert.Equal(t, "org3/repo3", rows[0].FullName)
	assert.Equal(t, "user2", rows[0].DeletedBy)
}

// TestSaveRepoPolicy: an owner saves owners at organisation scope; an unchanged form saves nothing.
func TestSaveRepoPolicy(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	ctx, _ := contexttest.MockContext(t, "POST /org/org3/settings")
	contexttest.LoadUser(t, ctx, 2)
	ctx.Org = &context.Organization{Organization: org, OrgLink: "/org/org3"}
	ctx.Req.Form = url.Values{"repos_visibility_change": {registry.ReposOwners}}
	assert.False(t, SaveRepoPolicy(ctx))
	assert.Equal(t, registry.ReposOwners, registry.String(registry.KeyReposVisibilityChange, slithub_setting.ScopeOfOrg(org.AsUser())))
}

// TestDeletedRepoPostRefused (A-19): a doer who is neither owner nor administrator cannot
// restore, and a non-administrator owner cannot purge, from the administrator page; the row stays pending.
func TestDeletedRepoPostRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	post := func(handler func(*context.Context), path string, doer int64) {
		ctx, _ := contexttest.MockContext(t, "POST /-/admin/repos/deleted/"+path)
		contexttest.LoadUser(t, ctx, doer)
		ctx.Req.Form = url.Values{"repo_id": {"3"}}
		handler(ctx)
		ok, err := slithub_repodeletion_model.IsPending(t.Context(), 3)
		require.NoError(t, err)
		assert.True(t, ok, "%s by user %d", path, doer)
	}
	post(RestoreRepoPost, "restore", 4)
	post(PurgeRepoPost, "purge", 4)
	post(PurgeRepoPost, "purge", 2)
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
}

// TestRepoPolicyRefusedPassesUpstreamErrors: upstream answers its own refusals with localized texts (X10-20).
func TestRepoPolicyRefusedPassesUpstreamErrors(t *testing.T) {
	assert.False(t, RepoPolicyRefused(nil, repo_model.ErrRepoAlreadyExist{Uname: "u", Name: "r"}))
	assert.False(t, RepoPolicyRefused(nil, repo_model.ErrRepoTransferInProgress{Uname: "u", Name: "r"}))
}

// TestRepoPolicyLockedAbove: a lock at the parent group locks the subgroup's fields, its own lock does not. // slithub: BR-REPO-01-009
func TestRepoPolicyLockedAbove(t *testing.T) { // slithub: BR-REPO-01-009
	s := registry.Scope{Kind: registry.ScopeOrg, ID: 17, OrgID: 17, Groups: []int64{3}}
	t.Cleanup(func() { registry.Replace(nil) })
	for id, want := range map[int64]bool{3: true, 17: false} {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: id, Key: registry.KeyReposBuiltinTemplates, Value: false, Locked: true}})
		assert.Equal(t, want, lockedAbove(registry.Resolve(registry.KeyReposBuiltinTemplates, s), s), "locked at %d", id)
	}
}
