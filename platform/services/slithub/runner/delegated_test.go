// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/slithub/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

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

func TestCheckDispatchInputsDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	grant(t, repo.ID, member.ID, perm.AccessModeAdmin)
	grant(t, repo.ID, sa.ID, perm.AccessModeWrite)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsPipelineVariablesRole, Value: "admin"}})
	wd := dispatchOf(t, "on:\n  workflow_dispatch:\n    inputs:\n      name:\n        type: string\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	check := func(ctx context.Context) error { return CheckDispatchInputs(ctx, member, repo, wd) }
	assert.NoError(t, check(ctx))
	assert.Error(t, check(delegated(t, member.ID, sa.ID)))
	grant(t, repo.ID, sa.ID, perm.AccessModeAdmin)
	assert.NoError(t, check(delegated(t, member.ID, sa.ID)))
}
