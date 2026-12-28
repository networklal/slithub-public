// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-IAM-05-020

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/packages"
	slithub_deploytoken_service "gitea.dev/services/slithub/deploytoken"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeployTokenJWTCarriesKeyAndRechecks: contract S43b section 2, container JWT: the claim carries the key ID; each
// request re-reads the key, so a deleted or expired key is refused at once, and a container JWT needs a package
// scope on /api/packages.
func TestDeployTokenJWTCarriesKeyAndRechecks(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	key, err := deploykey_model.AddDeployKeyToken(ctx, 1, "ctr", perm.AccessModeNone)
	require.NoError(t, err)
	side := &slithub_deploytoken_model.Side{KeyID: key.ID, Scopes: "write_container_registry"}
	require.NoError(t, slithub_deploytoken_model.Insert(ctx, side))
	jwt, err := packages.CreateAuthorizationToken(user_model.NewDeployKeyUserWithKeyID(key.ID), auth_model.AccessTokenScopeWritePackage)
	require.NoError(t, err)
	meta, err := packages.ParseAuthorizationToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, key.ID, meta.SlithubDeployKey)
	assert.Equal(t, user_model.DeployKeyUserID, meta.UserID)

	verify := func(kind slithub_deploytoken_model.Kind) (*user_model.User, reqctx.ContextData, error) {
		req := httptest.NewRequest(http.MethodGet, "/v2/user2/img/manifests/v1", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		data := reqctx.ContextData{}
		u, err := (&Auth{AllowGhostUser: true, SlithubKind: kind}).Verify(req, httptest.NewRecorder(), data, nil)
		return u, data, err
	}
	u, data, err := verify(slithub_deploytoken_model.KindContainer)
	require.NoError(t, err)
	got, ok := user_model.GetDeployKeyUserDeployKeyID(u)
	assert.True(t, ok)
	assert.Equal(t, key.ID, got)
	assert.Equal(t, auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage), data["ApiTokenScope"])

	u, _, err = verify(slithub_deploytoken_model.KindPackage)
	assert.Nil(t, u)
	assert.Error(t, err, "a container JWT without a package scope on /api/packages")

	side.ExpiresUnix = 1
	_, err = db.GetEngine(ctx).ID(side.ID).Cols("expires_unix").Update(side)
	require.NoError(t, err)
	u, _, err = verify(slithub_deploytoken_model.KindContainer)
	assert.Nil(t, u)
	assert.Error(t, err, "expired")

	side.ExpiresUnix = 0
	_, err = db.GetEngine(ctx).ID(side.ID).Cols("expires_unix").Update(side)
	require.NoError(t, err)
	_, err = db.DeleteByID[deploykey_model.DeployKey](ctx, key.ID)
	require.NoError(t, err)
	u, _, err = verify(slithub_deploytoken_model.KindContainer)
	assert.Nil(t, u)
	assert.Error(t, err, "deleted")
}

// TestDeployTokenJWTEndsAtRegenerate: X18a 4.1. A registry JWT minted from the old value works before Regenerate on
// both registries, is refused on both after it, and a JWT minted after the regeneration second works. No value is
// printed in a failure message.
func TestDeployTokenJWTEndsAtRegenerate(t *testing.T) {
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false) // the regeneration writes a token hash
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "x18a-jwt-test-fixture"))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})

	created, err := slithub_deploytoken_service.CreateForRepo(ctx, owner, repo, slithub_deploytoken_service.Options{
		Name: "jwt-regenerate", Scopes: []string{"write_container_registry", "write_package_registry"},
	})
	require.NoError(t, err)
	id := created.Key.ID
	oldValue := created.Key.Token

	mint := func() string {
		jwt, err := packages.CreateAuthorizationToken(user_model.NewDeployKeyUserWithKeyID(id), auth_model.AccessTokenScopeWritePackage)
		require.NoError(t, err)
		return jwt
	}
	verify := func(jwt string, kind slithub_deploytoken_model.Kind) (*user_model.User, error) {
		req := httptest.NewRequest(http.MethodGet, "/v2/user2/img/manifests/v1", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		return (&Auth{AllowGhostUser: true, SlithubKind: kind}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
	}
	kinds := map[string]slithub_deploytoken_model.Kind{"container": slithub_deploytoken_model.KindContainer, "package": slithub_deploytoken_model.KindPackage}

	j0 := mint()
	for name, kind := range kinds { // step 1, control: both JWT kinds work before Regenerate
		u, err := verify(j0, kind)
		require.NoError(t, err, "step 1: %s JWT before Regenerate", name)
		require.NotNil(t, u, "step 1: %s JWT before Regenerate", name)
	}

	rotated, err := slithub_deploytoken_service.Regenerate(ctx, owner, repo, id) // step 2
	require.NoError(t, err)
	for name, kind := range kinds { // step 3
		u, err := verify(j0, kind)
		assert.Error(t, err, "step 3: %s JWT of the old value after Regenerate", name)
		assert.Nil(t, u, "step 3: %s JWT of the old value after Regenerate", name)
	}
	_, err = deploykey_model.VerifyDeployKeyToken(ctx, oldValue)
	assert.Error(t, err, "step 3: the old value must not authenticate")
	verified, err := deploykey_model.VerifyDeployKeyToken(ctx, rotated.Token)
	require.NoError(t, err, "step 3: the new value must authenticate")
	assert.Equal(t, id, verified.ID)

	side, err := slithub_deploytoken_model.GetByKey(ctx, id) // step 4: a JWT from the next second on
	require.NoError(t, err)
	for time.Now().Unix() <= side.RegeneratedUnix {
		time.Sleep(50 * time.Millisecond)
	}
	j1 := mint()
	for name, kind := range kinds {
		u, err := verify(j1, kind)
		require.NoError(t, err, "step 4: %s JWT after the regeneration second", name)
		require.NotNil(t, u, "step 4: %s JWT after the regeneration second", name)
	}
}
