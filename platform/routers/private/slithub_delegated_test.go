// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private // slithub: BR-GOV-02-008

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grant makes uid a collaborator of the repository with mode, as rows.
func grant(t *testing.T, repoID, uid int64, mode perm.AccessMode) {
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Delete(&repo_model.Collaboration{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Delete(&access_model.Access{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repoID, UserID: uid, Mode: mode}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: repoID, UserID: uid, Mode: mode}))
}

func TestHookPreReceiveDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	grant(t, repo.ID, 4, perm.AccessModeWrite)
	grant(t, repo.ID, 5, perm.AccessModeWrite)
	require.NoError(t, db.Insert(ctx, &slithub_delegation_model.Grant{ServiceAccountID: 5, OrgID: 3, GrantedBy: 1, CreatedUnix: 1}))
	rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "probe", CanPush: true, EnableWhitelist: true}
	require.NoError(t, git_model.UpdateProtectBranch(ctx, repo, rule, git_model.WhitelistOptions{UserIDs: []int64{4}}))
	entry := func(orgID int64) string {
		b, err := json.Marshal(auditmeta.Delegate{ID: 5, MemberID: 4, OrgID: orgID})
		require.NoError(t, err)
		return string(b)
	}
	push := func(ref, delegate string) (int, string) {
		mockCtx, resp := contexttest.MockPrivateContext(t, "/")
		mockCtx.SetPathParam("owner", "user2")
		mockCtx.SetPathParam("repo", "repo2")
		RepoAssignment(mockCtx)
		require.False(t, mockCtx.Written())
		defer mockCtx.Repo.GitRepo.Close()
		web.SetForm(mockCtx, &private.HookOptions{
			UserID: 4, SlithubDelegate: delegate, RefFullNames: []git.RefName{git.RefName(ref)},
			OldCommitIDs: []string{"0000000000000000000000000000000000000000"}, NewCommitIDs: []string{"1032bbf17fbc0d9c95bb5418dabe8f8c99278700"},
		})
		HookPreReceive(mockCtx)
		return resp.Code, resp.Body.String()
	}
	const refused, unverified = "Not allowed to push to protected branch probe", "the service account of this push could not be verified"

	code, body := push("refs/heads/probe", entry(3))
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, refused)
	_, body = push("refs/heads/probe", "")
	assert.NotContains(t, body, refused)
	code, body = push("refs/heads/probe", entry(6))
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, unverified)

	rule.WhitelistUserIDs = []int64{4, 5}
	require.NoError(t, git_model.UpdateProtectBranch(ctx, repo, rule, git_model.WhitelistOptions{UserIDs: []int64{4, 5}}))
	_, body = push("refs/heads/probe", entry(3))
	assert.NotContains(t, body, refused)

	grant(t, repo.ID, 5, perm.AccessModeRead) // the order of the hook: the delegate is trusted before the permission is loaded
	code, body = push("refs/heads/other", entry(3))
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "User permission denied for writing.")
	_, body = push("refs/heads/other", "")
	assert.NotContains(t, body, "User permission denied for writing.")
}
