// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-IAM-05-020

import (
	"bytes"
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
	packages_module "gitea.dev/modules/packages"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeployTokenPackageWriteAudited: contract S43b section 2 (R8): an upload by a project deploy token links the new
// package to its repository and records deploy_token_package_write with the key, the token name, the package and the
// version, never the token or its hash; a user upload records no such event and links nothing.
func TestDeployTokenPackageWriteAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	key, err := deploykey_model.AddDeployKeyToken(ctx, 1, "ci-upload", perm.AccessModeNone)
	require.NoError(t, err)
	require.NoError(t, slithub_deploytoken_model.Insert(ctx, &slithub_deploytoken_model.Side{KeyID: key.ID, Scopes: "write_package_registry"}))

	upload := func(creator *user_model.User, name string) *packages_model.PackageVersion {
		buf, err := packages_module.CreateHashedBufferFromReader(bytes.NewReader([]byte("payload")))
		require.NoError(t, err)
		pv, _, err := CreatePackageOrAddFileToExisting(ctx,
			&PackageCreationInfo{PackageInfo: PackageInfo{Owner: owner, PackageType: packages_model.TypeGeneric, Name: name, Version: "1.0.0"}, Creator: creator},
			&PackageFileCreationInfo{PackageFileInfo: PackageFileInfo{Filename: "f.txt"}, Creator: creator, Data: buf, IsLead: true})
		require.NoError(t, err)
		return pv
	}
	events := func() []*audit_model.Event {
		var list []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", "deploy_token_package_write").Find(&list))
		return list
	}

	pv := upload(user_model.NewDeployKeyUserWithKeyID(key.ID), "by-token")
	p := unittest.AssertExistsAndLoadBean(t, &packages_model.Package{ID: pv.PackageID})
	assert.EqualValues(t, 1, p.RepoID, "linked to the token's repository")
	list := events()
	require.Len(t, list, 1)
	assert.Equal(t, audit_model.ScopeRepository, list[0].ScopeType)
	assert.EqualValues(t, 1, list[0].ScopeID)
	for _, want := range []string{`"key_id"`, `"ci-upload"`, `"by-token"`, `"1.0.0"`, `"generic"`} {
		assert.Contains(t, list[0].Metadata, want)
	}
	assert.NotContains(t, list[0].Metadata, key.Token)
	assert.NotContains(t, list[0].Metadata, key.TokenHash)
	assert.NotContains(t, list[0].Metadata, "gdt_")

	pv = upload(owner, "by-user")
	assert.Zero(t, unittest.AssertExistsAndLoadBean(t, &packages_model.Package{ID: pv.PackageID}).RepoID)
	assert.Len(t, events(), 1, "no event for a user upload")
}

// TestDeployTokenExistingVersionFileAudited: contract S43b section 2 (R8): a file a group deploy token adds to an
// existing version (helm provenance, nuget symbols) is recorded in the transaction of the file; a refused file, a
// failed record, a user's file and a file covered by an earlier event of the same upload leave no extra row.
func TestDeployTokenExistingVersionFileAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	key, err := deploykey_model.AddDeployKeyToken(ctx, 0, "ci-group", perm.AccessModeNone)
	require.NoError(t, err)
	require.NoError(t, slithub_deploytoken_model.Insert(ctx, &slithub_deploytoken_model.Side{KeyID: key.ID, OwnerID: owner.ID, Scopes: "write_package_registry"}))
	token := user_model.NewDeployKeyUserWithKeyID(key.ID)

	info := PackageInfo{Owner: owner, PackageType: packages_model.TypeHelm, Name: "Chart", Version: "1.0.0"}
	file := func(creator *user_model.User, name string) *PackageFileCreationInfo {
		buf, err := packages_module.CreateHashedBufferFromReader(bytes.NewReader([]byte(name)))
		require.NoError(t, err)
		return &PackageFileCreationInfo{PackageFileInfo: PackageFileInfo{Filename: name}, Creator: creator, Data: buf}
	}
	pv, _, err := CreatePackageAndAddFile(ctx, &PackageCreationInfo{PackageInfo: info, Creator: user}, file(user, "chart.tgz"))
	require.NoError(t, err)

	events := func() []*audit_model.Event {
		var list []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", "deploy_token_package_write").Find(&list))
		return list
	}
	files := func() int64 {
		n, err := db.GetEngine(ctx).Where("version_id = ?", pv.ID).Count(new(packages_model.PackageFile))
		require.NoError(t, err)
		return n
	}

	_, err = AddFileToExistingPackage(ctx, &info, file(user, "by-user"))
	require.NoError(t, err)
	assert.Empty(t, events(), "no event for a user file")

	_, err = AddFileToExistingPackage(ctx, &info, file(token, "chart.tgz.prov"))
	require.NoError(t, err)
	list := events()
	require.Len(t, list, 1)
	assert.Equal(t, audit_model.ScopeOrganization, list[0].ScopeType)
	assert.Equal(t, owner.ID, list[0].ScopeID)
	for _, want := range []string{`"key_id"`, `"ci-group"`, `"Chart"`, `"1.0.0"`, `"helm"`} {
		assert.Contains(t, list[0].Metadata, want)
	}
	assert.NotContains(t, list[0].Metadata, key.Token)

	_, err = AddFileToExistingPackage(ctx, &info, file(token, "chart.tgz.prov"))
	require.ErrorIs(t, err, packages_model.ErrDuplicatePackageFile)
	assert.Len(t, events(), 1, "no event for a refused file")

	covered := file(token, "symbols.pdb")
	covered.SlithubAudited = true
	_, err = AddFileToExistingPackage(ctx, &info, covered)
	require.NoError(t, err)
	assert.Len(t, events(), 1, "no second event inside one upload")

	before := files()
	_, err = db.DeleteByBean(ctx, &slithub_deploytoken_model.Side{KeyID: key.ID})
	require.NoError(t, err)
	_, err = AddFileToExistingPackage(ctx, &info, file(token, "after-delete"))
	require.ErrorIs(t, err, slithub_deploytoken_model.ErrRefused)
	assert.Equal(t, before, files(), "the file rolls back with the failed record")
	assert.Len(t, events(), 1)
}
