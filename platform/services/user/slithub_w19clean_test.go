// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-MIG-01-013

import (
	"testing"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteUserImportCredentials: a deleted account leaves no credential of an unfinished import.
func TestDeleteUserImportCredentials(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// secret-scan:fixture
	u := &user_model.User{Name: "w19importer", Email: "w19importer@example.com", Passwd: "Password1!x", IsActive: true}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	const payload = `{"auth_password_encrypted":"x"}`
	failed := &admin_model.Task{DoerID: u.ID, Status: structs.TaskStatusFailed, PayloadContent: payload}
	finished := &admin_model.Task{DoerID: u.ID, Status: structs.TaskStatusFinished, PayloadContent: payload}
	other := &admin_model.Task{DoerID: 2, Status: structs.TaskStatusFailed, PayloadContent: payload}
	for _, task := range []*admin_model.Task{failed, finished, other} {
		require.NoError(t, db.Insert(t.Context(), task))
	}

	require.NoError(t, user_service.DeleteUser(t.Context(), u, false))
	for task, want := range map[*admin_model.Task]string{failed: "{}", finished: payload, other: payload} {
		got := unittest.AssertExistsAndLoadBean(t, &admin_model.Task{ID: task.ID})
		assert.Equal(t, want, got.PayloadContent)
	}
}
