// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetEncryptionAtRest(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyStorageDiskEncryption, Value: "bitlocker", UpdatedBy: 1, UpdatedUnix: 1700000000}})
	t.Cleanup(func() { registry.Replace(nil) })

	ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/admin/encryption_at_rest")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	GetEncryptionAtRest(ctx)
	assert.Equal(t, http.StatusOK, resp.Code)
	var s api.SlithubEncryptionAtRest
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &s))
	require.Len(t, s.Items, 2)
	assert.False(t, s.Attested)
	disk := s.Items[1]
	assert.Equal(t, "bitlocker", disk.Value)
	assert.Equal(t, int64(1), disk.AttestedBy)
	assert.Equal(t, "user1", disk.AttestedByName)
	require.NotNil(t, disk.AttestedAt)
	assert.Len(t, s.Warnings, 1)
}
