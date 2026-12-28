// slithub: BR-REPO-03-004
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package release

import (
	"context"
	"testing"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-03-004 #11: the tag protection applies to the user who publishes, not to the draft's author.
func TestCreateTagUsesDoerForProtection(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	editor := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	require.NoError(t, git_model.InsertProtectedTag(t.Context(), &git_model.ProtectedTag{RepoID: repo.ID, NamePattern: "prot-*", AllowlistUserIDs: []int64{owner.ID}}))

	t.Cleanup(func() { // the fixture Git repository outlives the test database reload
		for _, tag := range []string{"prot-1", "prot-2"} {
			_, _, _ = gitcmd.NewCommand("tag", "-d").AddDashesAndList(tag).WithRepo(repo).RunStdString(context.Background())
		}
	})
	newRel := func(tag string) *repo_model.Release {
		return &repo_model.Release{RepoID: repo.ID, Repo: repo, PublisherID: owner.ID, Publisher: owner, TagName: tag, Target: "master", Title: tag}
	}
	// the draft's author is allowed, the editor who publishes it is not
	_, err = createTag(t.Context(), gitRepo, newRel("prot-1"), "", editor)
	require.Error(t, err)
	assert.True(t, IsErrProtectedTagName(err))
	assert.False(t, git.IsTagExist(t.Context(), repo, "prot-1"))
	// control: the allowed doer, and a nil doer (the publisher) create it
	created, err := createTag(t.Context(), gitRepo, newRel("prot-1"), "", owner)
	require.NoError(t, err)
	assert.True(t, created)
	created, err = createTag(t.Context(), gitRepo, newRel("prot-2"), "", nil)
	require.NoError(t, err)
	assert.True(t, created)
}
