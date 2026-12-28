// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting // slithub: BR-IAM-04-001

import (
	"strconv"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A missing key, another person's key and another person's externally managed key get one answer (LR-160).
func TestX26DeleteKeyOneAnswer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	source := &auth_model.Source{Type: auth_model.LDAP, Name: "x26-ldap", IsActive: true, Cfg: &ldap.Source{AttributeSSHPublicKey: "sshPublicKey"}}
	require.NoError(t, auth_model.CreateSource(t.Context(), source))
	key := func(owner, sourceID int64, name string, kind asymkey_model.KeyType) int64 {
		k := &asymkey_model.PublicKey{OwnerID: owner, Name: name, Fingerprint: name, Content: name, Mode: 2, Type: kind, LoginSourceID: sourceID}
		require.NoError(t, db.Insert(t.Context(), k))
		return k.ID
	}
	del := func(kind string, id int64) (int, string) {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/keys/delete?type="+kind+"&id="+strconv.FormatInt(id, 10))
		contexttest.LoadUser(t, ctx, 5)
		DeleteKey(ctx)
		return resp.Code, resp.Body.String()
	}
	for kind, keyType := range map[string]asymkey_model.KeyType{"ssh": asymkey_model.KeyTypeUser, "principal": asymkey_model.KeyTypePrincipal} {
		foreign := key(2, 0, "x26-foreign-"+kind, keyType)
		managed := key(2, source.ID, "x26-managed-"+kind, keyType)
		wantCode, want := del(kind, 999999)
		assert.Contains(t, want, "Failed to delete SSH")
		for _, id := range []int64{foreign, managed} {
			code, body := del(kind, id)
			assert.Equal(t, wantCode, code, kind)
			assert.JSONEq(t, want, body, kind) // the key order of the answer is not fixed
			unittest.AssertExistsAndLoadBean(t, &asymkey_model.PublicKey{ID: id})
		}
		own := key(5, 0, "x26-own-"+kind, keyType)
		del(kind, own)
		unittest.AssertNotExistsBean(t, &asymkey_model.PublicKey{ID: own})
	}
	ownManaged := key(5, source.ID, "x26-own-managed", asymkey_model.KeyTypeUser)
	_, body := del("ssh", ownManaged)
	assert.Contains(t, body, "settings.ssh_externally_managed")
	unittest.AssertExistsAndLoadBean(t, &asymkey_model.PublicKey{ID: ownManaged})

	// the wrong form type would skip the checks of the other: the answer is that of a missing key
	for _, c := range []struct {
		kind string
		id   int64
	}{
		{"principal", ownManaged},
		{"principal", key(5, 0, "x26-own-ssh", asymkey_model.KeyTypeUser)},
		{"ssh", key(5, 0, "x26-own-principal", asymkey_model.KeyTypePrincipal)},
	} {
		wantCode, want := del(c.kind, 999999)
		code, body := del(c.kind, c.id)
		assert.Equal(t, wantCode, code, c.kind)
		assert.JSONEq(t, want, body, c.kind)
		unittest.AssertExistsAndLoadBean(t, &asymkey_model.PublicKey{ID: c.id})
	}
}
