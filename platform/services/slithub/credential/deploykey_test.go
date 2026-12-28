// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"

	audit_model "gitea.dev/models/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const deployTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICV0MGX/W9IvLA4FXpIuUcdDcbj5KX4syHgsTy7soVgf"

func TestAddDeployKeyExpiry(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := &user_model.User{ID: 2, Name: "doer"}
	repo := func(id int64) *repo_model.Repository {
		return &repo_model.Repository{ID: id, OwnerID: 2, OwnerName: "doer", Name: "r"}
	}
	add := func(repoID int64, at *time.Time) error {
		_, err := AddDeployKey(ctx, doer, repo(repoID), "k", deployTestKey, perm.AccessModeRead, at)
		return err
	}
	expiry := func() []*slithub_credential_model.KeyExpiry {
		rows := []*slithub_credential_model.KeyExpiry{}
		require.NoError(t, db.GetEngine(ctx).Find(&rows))
		return rows
	}
	day := func(n int) *time.Time {
		at := time.Now().Add(time.Duration(n) * 24 * time.Hour)
		return &at
	}

	assert.ErrorContains(t, add(101, day(-1)), "expires_at: rule min")
	require.NoError(t, add(101, nil))
	assert.Empty(t, expiry())
	_, err := asymkey_service.DeleteRepoDeployKeys(ctx, 101)
	require.NoError(t, err)
	require.NoError(t, add(102, day(30)))
	require.Len(t, expiry(), 1)
	assert.ErrorIs(t, add(103, day(10)), util.ErrAlreadyExist) // one deploy key per public key
	require.Len(t, expiry(), 1)
	_, err = asymkey_service.DeleteRepoDeployKeys(ctx, 102)
	require.NoError(t, err)
	assert.Empty(t, expiry()) // the expiry goes with the key
}

type contextT = context.Context

type sshContext struct {
	contextT
	msg string
}

func (c *sshContext) PrivateUserErrorf(_ int, format string, _ ...any) { c.msg = format }
func (c *sshContext) PrivateInternalErrorf(format string, _ ...any)    { c.msg = format }

func TestRefuseDeployKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &slithub_credential_model.KeyExpiry{KeyID: 7, ExpiresUnix: 1}))
	for name, c := range map[string]struct {
		keyID int64
		owner user_model.User
		want  string
	}{
		"expired":      {7, user_model.User{IsActive: true}, "has expired"},
		"prohibited":   {8, user_model.User{IsActive: true, ProhibitLogin: true}, "owner account is disabled"},
		"inactive":     {8, user_model.User{}, "owner account is disabled"},
		"organisation": {8, user_model.User{Type: user_model.UserTypeOrganization}, ""},
		"fresh":        {8, user_model.User{IsActive: true}, ""},
	} {
		ctx := &sshContext{contextT: t.Context()}
		refused := RefuseDeployKey(ctx, &asymkey_model.PublicKey{ID: c.keyID}, &repo_model.Repository{ID: 1, Owner: &c.owner})
		assert.Equal(t, c.want != "", refused, name)
		assert.Contains(t, ctx.msg, c.want, name)
	}
}

// X27: a key added by either way leaves one event with its name and right.
func TestKeyEvents(t *testing.T) {
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	count := func(action audit_model.Action) int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(action)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	ssh, deploy, gone := count(audit_model.UserKeySSHAdd), count(audit_model.RepositoryDeployKeyAdd), count(audit_model.RepositoryDeployKeyRemove)
	key, err := AddDeployKey(ctx, doer, repo, "x27", deployTestKey, perm.AccessModeRead, nil)
	require.NoError(t, err)
	_, err = asymkey_service.DeleteDeployKey(ctx, repo, key.ID)
	require.NoError(t, err)
	assert.Equal(t, deploy+1, count(audit_model.RepositoryDeployKeyAdd))
	assert.Equal(t, gone+1, count(audit_model.RepositoryDeployKeyRemove))
	removed := new(audit_model.Event)
	has, err := db.GetEngine(ctx).Where("action = ?", string(audit_model.RepositoryDeployKeyRemove)).Desc("id").Get(removed)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, map[string]any{"name": "x27", "access_mode": "read"}, audit_model.DecodeMetadata(removed.Metadata)["before"])
	expires := time.Now().Add(24 * time.Hour)
	_, err = AddPublicKey(ctx, doer, doer.ID, "x27", deployTestKey, &expires)
	require.NoError(t, err)
	assert.Equal(t, ssh+1, count(audit_model.UserKeySSHAdd))
}
