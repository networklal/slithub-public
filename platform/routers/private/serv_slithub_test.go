// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServRefusesOutsideAllowList (contract S47 Reading (e), 4.5): the private serv request carries the SSH client
// address as slithub_addr; a user key and a deploy key are refused outside the list of the owner and without an
// address, and served from inside.
func TestServRefusesOutsideAllowList(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const content = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICV0MGX/W9IvLA4FXpIuUcdDcbj5KX4syHgsTy7soVgf" // a public key
	dk := &asymkey_model.PublicKey{Name: "s47-deploy", Fingerprint: "SHA256:s47-deploy", Content: content, Mode: perm.AccessModeRead, Type: asymkey_model.KeyTypeDeploy}
	require.NoError(t, db.Insert(ctx, dk))
	uk := &asymkey_model.PublicKey{OwnerID: 2, Name: "s47-user", Fingerprint: "SHA256:s47-user", Content: content, Mode: perm.AccessModeWrite, Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(ctx, uk))
	require.NoError(t, db.Insert(ctx, &deploykey_model.DeployKey{KeyID: dk.ID, RepoID: 3, Name: "s47-deploy", Fingerprint: dk.Fingerprint, Mode: perm.AccessModeRead, KeyType: deploykey_model.KeyTypeSSH}))
	require.NoError(t, slithub_ipallow_model.Insert(ctx, &slithub_ipallow_model.Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", 3).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})

	serv := func(keyID string, addr string) (int, string) {
		mockCtx, resp := contexttest.MockPrivateContext(t, "/?mode=1&verb=git-upload-pack&slithub_addr="+addr)
		mockCtx.SetPathParam("keyid", keyID)
		mockCtx.SetPathParam("owner", "org3")
		mockCtx.SetPathParam("repo", "repo3")
		ServCommand(mockCtx)
		return resp.Code, resp.Body.String()
	}
	for name, id := range map[string]int64{"user key": uk.ID, "deploy key": dk.ID} {
		keyID := strconv.FormatInt(id, 10)
		code, body := serv(keyID, "198.51.100.7")
		assert.Equal(t, http.StatusForbidden, code, "%s from outside", name)
		assert.Contains(t, body, "ip_allow_list", "%s from outside", name)
		code, body = serv(keyID, "")
		assert.Equal(t, http.StatusForbidden, code, "%s without an address", name)
		assert.Contains(t, body, "ip_allow_list", "%s without an address", name)
		_, body = serv(keyID, "192.0.2.7")
		assert.NotContains(t, body, "ip_allow_list", "%s from inside", name)
	}
}
