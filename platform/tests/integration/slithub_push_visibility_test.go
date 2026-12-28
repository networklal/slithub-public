// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-ORG-03-004

import (
	"net/url"
	"testing"

	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	repo_service "gitea.dev/services/repository"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubPushOptionPrivateKeepsVisibilityPolicy: BR-ORG-03-004 a repository admin cannot make an empty private
// organisation repository public with git push -o repo.private=false while repos.visibility_change is owners.
func TestSlithubPushOptionPrivateKeepsVisibilityPolicy(t *testing.T) {
	onGiteaRun(t, func(t *testing.T, u *url.URL) {
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
		org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
		// Set and Unset reload the registry from the database, so the fixture egress switches stay (A-88).
		scope := slithub_setting.ScopeOfOrg(org)
		_, err := slithub_setting.Set(t.Context(), owner, scope, registry.KeyReposVisibilityChange, registry.ReposOwners)
		require.NoError(t, err)
		defer func() {
			assert.NoError(t, slithub_setting.Unset(t.Context(), owner, scope, registry.KeyReposVisibilityChange))
		}()

		push := func(name string, pusher *user_model.User) *repo_model.Repository {
			repo, err := repo_service.CreateRepository(t.Context(), owner, org, repo_service.CreateRepoOptions{
				Name: name, AutoInit: false, DefaultBranch: "master", IsPrivate: true,
			})
			require.NoError(t, err)
			require.NoError(t, repo_service.AddOrUpdateCollaborator(t.Context(), repo, admin, perm.AccessModeAdmin))
			gitPath := t.TempDir()
			doGitInitTestRepository(gitPath)(t)
			ru := *u
			ru.Path = repo.FullName() + ".git"
			ru.User = url.UserPassword(pusher.LowerName, userPassword)
			doGitAddRemote(gitPath, "origin", &ru)(t)
			doGitPushTestRepository(gitPath, "origin", "master", "-o", "repo.private=false")(t)
			return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
		}

		assert.True(t, push("x10a-vis", admin).IsPrivate, "a repository admin's push option must not make the repository public")
		assert.False(t, push("x10a-vis2", owner).IsPrivate, "an owner's push option makes the empty repository public")
	})
}
