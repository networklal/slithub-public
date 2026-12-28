// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package container // slithub: BR-IAM-05-020

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	container_module "gitea.dev/modules/packages/container"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	packages_service "gitea.dev/services/packages"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// TestContainerPushLinksImage: contract S43b section 2 (ruling P22): the blob upload row and the manifest row of a
// project token push are linked to its repository; a second push passes; a token of another repository is refused
// on the linked image; the manifest push records deploy_token_package_write.
func TestContainerPushLinksImage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	token := func(repoID int64, name string) *user_model.User {
		key, err := deploykey_model.AddDeployKeyToken(ctx, repoID, name, perm.AccessModeNone)
		require.NoError(t, err)
		require.NoError(t, slithub_deploytoken_model.Insert(ctx, &slithub_deploytoken_model.Side{KeyID: key.ID, Scopes: "write_container_registry"}))
		return user_model.NewDeployKeyUserWithKeyID(key.ID)
	}
	r1, r2 := token(1, "r1"), token(2, "r2")
	pi := &packages_service.PackageInfo{Owner: owner, Name: "img"}
	push := func(doer *user_model.User) error {
		if _, err := getOrCreateUploadVersion(ctx, pi, doer); err != nil {
			return err
		}
		return db.WithTx(ctx, func(ctx context.Context) error {
			_, err := createPackageAndVersion(ctx, &manifestCreationInfo{Owner: owner, Creator: doer, Image: "img", Reference: "v1", IsTagged: true},
				&container_module.Metadata{Type: container_module.TypeOCI, Platform: container_module.DefaultPlatform})
			return err
		})
	}
	require.NoError(t, push(r1))
	p, err := packages_model.GetPackageByName(ctx, owner.ID, packages_model.TypeContainer, "img")
	require.NoError(t, err)
	assert.EqualValues(t, 1, p.RepoID, "the blob upload row links the image")
	require.NoError(t, push(r1), "a second push of the same image passes")
	assert.ErrorIs(t, push(r2), slithub_deploytoken_model.ErrRefused, "an image linked to another repository is refused")

	n, err := db.GetEngine(ctx).Where("action = ?", "deploy_token_package_write").Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 2, n, "each manifest push is audited")

	// the manifest write point links a package it creates too
	_, err = getOrCreateUploadVersion(ctx, &packages_service.PackageInfo{Owner: owner, Name: "byuser"}, owner)
	require.NoError(t, err)
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		_, err := createPackageAndVersion(ctx, &manifestCreationInfo{Owner: owner, Creator: r1, Image: "fresh", Reference: "v1"},
			&container_module.Metadata{Type: container_module.TypeOCI, Platform: container_module.DefaultPlatform})
		return err
	}))
	fresh, err := packages_model.GetPackageByName(ctx, owner.ID, packages_model.TypeContainer, "fresh")
	require.NoError(t, err)
	assert.EqualValues(t, 1, fresh.RepoID)
	byUser, err := packages_model.GetPackageByName(ctx, owner.ID, packages_model.TypeContainer, "byuser")
	require.NoError(t, err)
	assert.Zero(t, byUser.RepoID, "a user push links nothing")
}
