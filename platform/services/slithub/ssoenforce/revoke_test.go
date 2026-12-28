// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareRevoked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_ssoenforce_model.Revocation))
	require.NoError(t, err)
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(slithub_ssoenforce_model.ResetCache)
}

func tokenData(id int64) map[string]any {
	return map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:" + strconv.FormatInt(id, 10)}
}

func revokeRow(t *testing.T, owner int64, kind string, id, uid int64, fp string) {
	require.NoError(t, db.Insert(t.Context(), &slithub_ssoenforce_model.Revocation{OwnerID: owner, Kind: kind, CredentialID: id, UserID: uid, Fingerprint: fp, RevokedBy: 1, RevokedUnix: 1}))
}

func TestRevokedToken(t *testing.T) {
	prepareRevoked(t)
	ctx := t.Context()
	assert.False(t, RevokedToken(ctx, map[string]any{}), "no token")
	assert.False(t, RevokedToken(ctx, tokenData(70)))
	revokeRow(t, 0, slithub_ssoenforce_model.KindToken, 70, 2, "")
	assert.True(t, RevokedToken(ctx, tokenData(70)))
	revokeRow(t, org3, slithub_ssoenforce_model.KindToken, 71, 2, "")
	assert.False(t, RevokedToken(ctx, tokenData(71)), "an organisation row does not end authentication")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	assert.True(t, RevokedToken(canceled, tokenData(72)), "a lookup error refuses (fail closed)")
}

func TestRefuseRevokedForOrg(t *testing.T) {
	prepareRevoked(t)
	ctx := t.Context()
	member := pick(t, ctx, org3, true)
	assert.False(t, slithub_ssoenforce_model.AnyEnforced(ctx), "nothing enforces SSO")
	revokeRow(t, org3, slithub_ssoenforce_model.KindToken, 80, member.ID, "")
	r := Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: tokenData(80)})
	require.NotNil(t, r)
	assert.Equal(t, http.StatusForbidden, r.Code)
	assert.Contains(t, r.Message, "sso: rule sso_revoked")
	grouptree.Replace([]grouptree.Node{{OrgID: 7, ParentID: org3, Segment: "sub", Depth: 2}}, map[int64]string{org3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	assert.NotNil(t, Refuse(ctx, Request{Doer: member, OwnerID: 7, Data: tokenData(80)}), "a subgroup is refused")
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: 6, Data: tokenData(80)}), "another owner is not")
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: tokenData(81)}), "another token is not")
	revokeRow(t, org3, slithub_ssoenforce_model.KindSSHKey, 82, member.ID, "SHA256:s41")
	assert.NotNil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, SSHKeyID: 83, SSHFingerprint: "SHA256:s41"}), "the fingerprint matches")
}

func TestRefuseServRevokedKey(t *testing.T) {
	prepareRevoked(t)
	ctx := t.Context()
	member := pick(t, ctx, org3, true)
	key := &asymkey_model.PublicKey{ID: 90, OwnerID: member.ID, Type: asymkey_model.KeyTypeUser, Fingerprint: "SHA256:s41-serv"}
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, key, member, member.Name, ""), "nothing revoked, nothing enforced")
	revokeRow(t, 0, slithub_ssoenforce_model.KindSSHKey, 90, member.ID, key.Fingerprint)
	p := &privCtx{Context: ctx}
	assert.True(t, RefuseServ(p, key, member, member.Name, ""))
	assert.Equal(t, http.StatusUnauthorized, p.status)
	again := &asymkey_model.PublicKey{ID: 91, OwnerID: member.ID, Type: asymkey_model.KeyTypeUser, Fingerprint: key.Fingerprint}
	assert.True(t, RefuseServ(&privCtx{Context: ctx}, again, member, member.Name, ""), "the same public key re-added under a new ID stays refused")
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, &asymkey_model.PublicKey{ID: 90, Type: asymkey_model.KeyTypeDeploy}, member, member.Name, ""), "a deploy key is exempt")
	p = &privCtx{Context: ctx}
	revokeRow(t, org3, slithub_ssoenforce_model.KindSSHKey, 92, member.ID, "SHA256:s41-org")
	assert.True(t, RefuseServ(p, &asymkey_model.PublicKey{ID: 92, OwnerID: member.ID, Type: asymkey_model.KeyTypeUser, Fingerprint: "SHA256:s41-org"}, member, "org3", ""))
	assert.Equal(t, http.StatusForbidden, p.status, "an organisation revocation refuses on that organisation")
}
