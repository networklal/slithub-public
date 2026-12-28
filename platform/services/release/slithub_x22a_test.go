// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package release // slithub: BR-REPO-03-004

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-80: publishing a release creates a Git ref, which needs code write. A draft is allowed; publishing it is checked.
func TestCreateTagNeedsCodeWrite(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // reads the public repository only
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	t.Cleanup(func() { // the fixture Git repository outlives the test database reload
		_, _, _ = gitcmd.NewCommand("tag", "-d").AddDashesAndList("x22a-1").WithRepo(repo).RunStdString(context.Background())
	})
	rel := &repo_model.Release{RepoID: repo.ID, Repo: repo, PublisherID: reader.ID, Publisher: reader, TagName: "x22a-1", Target: "master", Title: "x22a-1", IsDraft: true}

	_, err = createTag(t.Context(), gitRepo, rel, "", reader)
	require.NoError(t, err) // a draft creates no tag
	rel.IsDraft = false
	_, err = createTag(t.Context(), gitRepo, rel, "", reader)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, git.IsTagExist(t.Context(), repo, "x22a-1"))
	created, err := createTag(t.Context(), gitRepo, rel, "", owner)
	require.NoError(t, err)
	assert.True(t, created)
}

// LR-80, delegated: a service account that only reads code gives the member it acts for no tag outside the
// member's own namespace.
func TestCreateTagDelegatedNeedsBothCodeWrites(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of org3
	_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypeCode, AccessMode: perm.AccessModeRead}))
	ctx := reqctx.NewRequestContextForTest(t)
	ctx.GetData()[auditmeta.DataKeyDelegate] = auditmeta.Delegate{ID: 4, MemberID: member.ID, OrgID: 3}

	for repoID, refused := range map[int64]bool{3: true, 1: false} { // org3/repo3; user2/repo1
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
		gitRepo, err := git.OpenRepository(t.Context(), repo)
		require.NoError(t, err)
		defer gitRepo.Close()
		t.Cleanup(func() {
			_, _, _ = gitcmd.NewCommand("tag", "-d").AddDashesAndList("x22a-2").WithRepo(repo).RunStdString(context.Background())
		})
		rel := &repo_model.Release{RepoID: repo.ID, Repo: repo, PublisherID: member.ID, Publisher: member, TagName: "x22a-2", Target: repo.DefaultBranch, Title: "x22a-2"}
		_, err = createTag(ctx, gitRepo, rel, "", member)
		if refused {
			assert.ErrorIs(t, err, util.ErrPermissionDenied)
			assert.False(t, git.IsTagExist(t.Context(), repo, "x22a-2"))
		} else {
			assert.NoError(t, err)
		}
	}
}
