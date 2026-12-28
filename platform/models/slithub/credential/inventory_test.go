// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"testing"

	"gitea.dev/models/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Frozen minimal copies of the upstream tables the inventory reads; models/auth imports this package, so the
// upstream models cannot be imported here. TestMain registers them without fixtures; each test empties them.
type invPublicKey struct {
	ID          int64 `xorm:"pk autoincr"`
	OwnerID     int64
	Name        string
	Fingerprint string
	Mode        int
	Type        int
	CreatedUnix int64
	UpdatedUnix int64
}

func (invPublicKey) TableName() string { return "public_key" }

type invDeployKey struct {
	ID          int64 `xorm:"pk autoincr"`
	KeyID       int64
	RepoID      int64
	Name        string
	Fingerprint string
	Mode        int
	CreatedUnix int64
	UpdatedUnix int64
}

func (invDeployKey) TableName() string { return "deploy_key" }

type invGPGKey struct {
	ID                int64 `xorm:"pk autoincr"`
	OwnerID           int64
	KeyID             string
	PrimaryKeyID      string
	CreatedUnix       int64
	ExpiredUnix       int64
	CanSign           bool
	CanEncryptComms   bool
	CanEncryptStorage bool
	CanCertify        bool
}

func (invGPGKey) TableName() string { return "gpg_key" }

type invApp struct {
	ID                 int64 `xorm:"pk autoincr"`
	UID                int64 `xorm:"uid"`
	Name               string
	ClientID           string
	ConfidentialClient bool
	CreatedUnix        int64
}

func (invApp) TableName() string { return "oauth2_application" }

type invGrant struct {
	ID            int64 `xorm:"pk autoincr"`
	UserID        int64
	ApplicationID int64
	UpdatedUnix   int64
}

func (invGrant) TableName() string { return "oauth2_grant" }

type invRepo struct {
	ID        int64 `xorm:"pk autoincr"`
	OwnerID   int64
	OwnerName string
	Name      string
}

func (invRepo) TableName() string { return "repository" }

type invUser struct {
	ID   int64 `xorm:"pk autoincr"`
	Name string
}

func (invUser) TableName() string { return "user" }

var inventoryBeans = []any{new(invPublicKey), new(invDeployKey), new(invGPGKey), new(invApp), new(invGrant), new(invRepo), new(invUser)}

const (
	ownerA = 9001
	ownerB = 9002
)

func resetInventory(t *testing.T) {
	reset(t)
	ctx := t.Context()
	require.NoError(t, db.TruncateBeans(ctx, inventoryBeans...))
	_, err := db.GetEngine(ctx).Exec("DELETE FROM access_token")
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &invUser{ID: ownerA, Name: "alice"}, &invUser{ID: ownerB, Name: "bob"}))
}

func addToken(t *testing.T, uid int64, name string, created, updated int64) int64 {
	tok := &testAccessToken{UID: uid, Name: name, TokenHash: name + "-hash", Scope: "read:user", CreatedUnix: created, UpdatedUnix: updated}
	require.NoError(t, db.Insert(t.Context(), tok))
	return tok.ID
}

func addPublicKey(t *testing.T, owner int64, name string, typ int, created int64) int64 {
	k := &invPublicKey{OwnerID: owner, Name: name, Fingerprint: "SHA256:" + name, Mode: accessModeWrite, Type: typ, CreatedUnix: created, UpdatedUnix: created}
	require.NoError(t, db.Insert(t.Context(), k))
	return k.ID
}

func TestCountInventory(t *testing.T) {
	resetInventory(t)
	ctx := t.Context()
	addToken(t, ownerA, "t1", 100, 100)
	addPublicKey(t, ownerA, "user-key", keyTypeUser, 100)
	dk := addPublicKey(t, 0, "deploy-pk", 2, 100)
	addPublicKey(t, ownerA, "principal", 3, 100)
	require.NoError(t, db.Insert(ctx, &invRepo{ID: 7, OwnerID: ownerA, OwnerName: "alice", Name: "r"}))
	require.NoError(t, db.Insert(ctx, &invDeployKey{KeyID: dk, RepoID: 7, Name: "dk", Mode: accessModeRead, CreatedUnix: 100}))
	require.NoError(t, db.Insert(ctx, &invGPGKey{OwnerID: ownerA, KeyID: "AAAA", CanSign: true}, &invGPGKey{OwnerID: ownerA, KeyID: "BBBB", PrimaryKeyID: "AAAA"}))
	require.NoError(t, db.Insert(ctx, &invApp{UID: 0, Name: "inst", ClientID: "c1"}))

	counts, err := CountInventory(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{TypeAccessToken: 1, TypeProjectToken: 0, TypeGroupToken: 0, TypeSSHKey: 1, TypeDeployKey: 1, TypeGPGKey: 1, TypeOAuth2App: 1}, counts)
}

func TestListInventory(t *testing.T) {
	resetInventory(t)
	ctx := t.Context()
	t1 := addToken(t, ownerA, "old", 100, 200) // updated after created: last use 200
	t2 := addToken(t, ownerA, "new", 300, 300) // last use from slithub_token_use
	addToken(t, ownerB, "other", 300, 300)
	require.NoError(t, db.Insert(ctx, &TokenUse{TokenID: t2, IP: "1.2.3.4", UsedUnix: 350}))
	require.NoError(t, db.Insert(ctx, &TokenExpiry{TokenID: t2, ExpiresUnix: 9999}))
	require.NoError(t, SaveTokenRecord(ctx, &TokenRecord{TokenID: t1, RevokedUnix: 400, RevokeReason: RevokeReasonAdmin}))

	rows, total, err := ListInventory(ctx, TypeAccessToken, ownerA, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	require.Len(t, rows, 2)
	assert.Equal(t, t2, rows[0].ID, "newest first")
	assert.Equal(t, "alice", rows[0].OwnerName)
	assert.Equal(t, "read:user", rows[0].Scope)
	assert.EqualValues(t, 350, rows[0].LastUsedUnix)
	assert.EqualValues(t, 9999, rows[0].ExpiresUnix)
	assert.EqualValues(t, 200, rows[1].LastUsedUnix)
	assert.EqualValues(t, 400, rows[1].RevokedUnix, "a revoked token stays listed")

	_, total, err = ListInventory(ctx, TypeAccessToken, 0, db.ListOptions{Page: 1, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)

	k := addPublicKey(t, ownerA, "k", keyTypeUser, 100)
	require.NoError(t, db.Insert(ctx, &KeyExpiry{KeyID: k, ExpiresUnix: 5000}))
	rows, _, err = ListInventory(ctx, TypeSSHKey, ownerA, db.ListOptions{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "write", rows[0].Scope)
	assert.EqualValues(t, 5000, rows[0].ExpiresUnix)
	assert.Zero(t, rows[0].LastUsedUnix)

	require.NoError(t, db.Insert(ctx, &invApp{ID: 5, UID: ownerB, Name: "app", ClientID: "cid", ConfidentialClient: true}))
	require.NoError(t, db.Insert(ctx, &invGrant{UserID: ownerA, ApplicationID: 5, UpdatedUnix: 777}))
	rows, _, err = ListInventory(ctx, TypeOAuth2App, ownerB, db.ListOptions{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "cid", rows[0].ClientID)
	assert.Equal(t, "confidential", rows[0].Scope)
	assert.EqualValues(t, 777, rows[0].LastUsedUnix)
}

func TestBulkCandidates(t *testing.T) {
	resetInventory(t)
	ctx := t.Context()
	ta := addToken(t, ownerA, "a", 100, 100)
	addToken(t, ownerA, "late", 500, 500)
	tb := addToken(t, ownerB, "b", 100, 100)
	ka := addPublicKey(t, ownerA, "ka", keyTypeUser, 100)
	addPublicKey(t, ownerA, "deploy", 2, 100)
	addPublicKey(t, ownerA, "principal", 3, 100)
	addPublicKey(t, ownerA, "late", keyTypeUser, 500)

	ids, err := BulkCandidates(ctx, TypeAccessToken, ownerA, 200, 10)
	require.NoError(t, err)
	assert.Equal(t, []int64{ta}, ids)
	ids, err = BulkCandidates(ctx, TypeAccessToken, 0, 200, 10)
	require.NoError(t, err)
	assert.Equal(t, []int64{ta, tb}, ids)
	ids, err = BulkCandidates(ctx, TypeAccessToken, 0, 200, 1)
	require.NoError(t, err)
	assert.Len(t, ids, 1)
	ids, err = BulkCandidates(ctx, TypeSSHKey, 0, 200, 10)
	require.NoError(t, err)
	assert.Equal(t, []int64{ka}, ids, "deploy keys and principals are never candidates")
	ids, err = BulkCandidates(ctx, TypeDeployKey, 0, 200, 10)
	require.NoError(t, err)
	assert.Empty(t, ids)
}

func TestDeleteTokenSideRows(t *testing.T) {
	resetInventory(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &TokenExpiry{TokenID: 1, ExpiresUnix: 1}, &TokenExpiry{TokenID: 2, ExpiresUnix: 1}))
	require.NoError(t, SaveTokenRecord(ctx, &TokenRecord{TokenID: 1, Description: "x"}))
	require.NoError(t, db.Insert(ctx, &TokenUse{TokenID: 1, IP: "a", UsedUnix: 1}))
	require.NoError(t, DeleteTokenSideRows(ctx, nil))
	require.NoError(t, DeleteTokenSideRows(ctx, []int64{1}))
	n, err := db.GetEngine(ctx).Count(new(TokenExpiry))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "token 2 keeps its expiry")
	for _, bean := range []any{new(TokenRecord), new(TokenUse)} {
		n, err = db.GetEngine(ctx).Count(bean)
		require.NoError(t, err)
		assert.Zero(t, n)
	}
}
