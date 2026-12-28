// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package task

import (
	"testing"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

const slithubAddr = "http://u:s3cr3tpw@host.example/x.git"

func slithubOpts(name string) base.MigrateOptions {
	// secret-scan:fixture (made-up value)
	return base.MigrateOptions{RepoName: name, OriginalURL: slithubAddr, CloneAddr: slithubAddr, AuthPassword: "s3cr3tpw", AuthToken: "s3cr3tpw"}
}

func TestCreateMigrateTaskStoresNoCredential(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	task, err := CreateMigrateTask(t.Context(), user, user, slithubOpts("slithub-imported"))
	require.NoError(t, err)
	stored := unittest.AssertExistsAndLoadBean(t, &admin_model.Task{ID: task.ID})
	assert.NotContains(t, stored.PayloadContent, "s3cr3tpw")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: task.RepoID})
	assert.Equal(t, "http://host.example/x.git", repo.OriginalURL)
}

func TestCreateMigrateTaskRefusedClearsPayload(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := CreateMigrateTask(t.Context(), user, user, slithubOpts("repo1"))
	assert.True(t, repo_model.IsErrRepoAlreadyExist(err), "%v", err)
	task := &admin_model.Task{}
	has, err := db.GetEngine(t.Context()).Desc("id").Get(task)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, structs.TaskStatusFailed, task.Status)
	assert.Zero(t, task.RepoID)
	assert.Equal(t, "{}", task.PayloadContent)
}

func TestFinishMigrateTaskClearsCredentials(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	opts := slithubOpts("slithub-lfs")
	opts.LFSEndpoint = "https://u:s3cr3tpw@lfs.example/x"
	task, err := CreateMigrateTask(t.Context(), user, user, opts)
	require.NoError(t, err)
	require.NoError(t, admin_model.FinishMigrateTask(t.Context(), task))
	stored := unittest.AssertExistsAndLoadBean(t, &admin_model.Task{ID: task.ID})
	assert.NotContains(t, stored.PayloadContent, "s3cr3tpw")
	assert.NotContains(t, stored.PayloadContent, "_encrypted")
}
