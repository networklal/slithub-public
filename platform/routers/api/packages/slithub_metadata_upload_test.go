// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-IAM-05-020

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	packages_module "gitea.dev/modules/packages"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/routers/api/packages/conan"
	"gitea.dev/routers/api/packages/maven"
	"gitea.dev/routers/api/packages/npm"
	"gitea.dev/routers/api/packages/rpm"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	deploytoken_service "gitea.dev/services/slithub/deploytoken"

	"github.com/stretchr/testify/require"
)

type uploadFixture struct {
	t           *testing.T
	owner, doer *user_model.User
	keyID       int64
}

func newUploadFixture(t *testing.T) *uploadFixture {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	key, err := deploykey_model.AddDeployKeyToken(t.Context(), 0, "r7-upload", perm.AccessModeNone)
	require.NoError(t, err)
	require.NoError(t, deploytoken_model.Insert(t.Context(), &deploytoken_model.Side{KeyID: key.ID, OwnerID: owner.ID, Scopes: "write_package_registry"}))
	return &uploadFixture{t: t, owner: owner, doer: user_model.NewDeployKeyUserWithKeyID(key.ID), keyID: key.ID}
}

func (f *uploadFixture) request(path, body string) (*context.Context, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockContext(f.t, "PUT "+strings.TrimSuffix(setting.AppURL, "/")+path)
	ctx.Package = &context.Package{Owner: f.owner}
	ctx.Doer = f.doer
	ctx.Req.Body = io.NopCloser(strings.NewReader(body))
	return ctx, resp
}

func (f *uploadFixture) events() []*audit_model.Event {
	var events []*audit_model.Event
	require.NoError(f.t, db.GetEngine(f.t.Context()).Where("action = ?", "deploy_token_package_write").OrderBy("id").Find(&events))
	return events
}

func (f *uploadFixture) version(typ packages_model.Type, name string) *packages_model.PackageVersion {
	v, err := packages_model.GetVersionByNameAndVersion(f.t.Context(), f.owner.ID, typ, name, "1.0.0")
	require.NoError(f.t, err)
	return v
}

func TestDeployTokenRPMErrataAudited(t *testing.T) {
	f := newUploadFixture(t)
	p := &packages_model.Package{OwnerID: f.owner.ID, Type: packages_model.TypeRpm, Name: "r7", LowerName: "r7"}
	require.NoError(t, db.Insert(t.Context(), p))
	require.NoError(t, db.Insert(t.Context(), &packages_model.PackageVersion{PackageID: p.ID, CreatorID: 2, Version: "1.0.0", LowerVersion: "1.0.0", MetadataJSON: "null"}))
	post := func(name, body string, doer *user_model.User) int {
		ctx, resp := f.request("/errata", body)
		ctx.Req.Method = "POST"
		ctx.Doer = doer
		ctx.SetPathParam("name", name)
		ctx.SetPathParam("version", "1.0.0")
		ctx.SetPathParam("group", "r7")
		rpm.UploadErrata(ctx)
		return resp.Code
	}
	require.Equal(t, 404, post("missing", "[]", f.doer))
	require.Equal(t, 400, post("r7", "{", f.doer))
	require.Empty(t, f.events())
	require.Equal(t, 200, post("r7", `[{"id":"A"},{"id":"B"}]`, f.doer))
	events := f.events()
	require.Len(t, events, 1)
	require.Equal(t, audit_model.ScopeOrganization, events[0].ScopeType)
	require.Equal(t, f.owner.ID, events[0].ScopeID)
	for _, want := range []string{"rpm", "r7-upload", "1.0.0", `"package":"r7"`} {
		require.Contains(t, events[0].Metadata, want)
	}
	stale := f.version(packages_model.TypeRpm, "r7")
	metadata := stale.MetadataJSON
	require.Contains(t, metadata, `"id":"A"`)
	require.Contains(t, metadata, `"id":"B"`)
	require.Equal(t, 200, post("r7", `[{"id":"C"}]`, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})))
	before := f.version(packages_model.TypeRpm, "r7").MetadataJSON
	require.Contains(t, before, `"id":"C"`)
	require.Error(t, deploytoken_service.StoreRPMErrata(t.Context(), f.doer, stale, metadata))
	require.Equal(t, before, f.version(packages_model.TypeRpm, "r7").MetadataJSON)
	require.Len(t, f.events(), 1)
	_, err := db.DeleteByBean(t.Context(), &deploytoken_model.Side{KeyID: f.keyID})
	require.NoError(t, err)
	require.Equal(t, 500, post("r7", `[{"id":"D"}]`, f.doer))
	require.Equal(t, before, f.version(packages_model.TypeRpm, "r7").MetadataJSON)
	require.Len(t, f.events(), 1)
}

func TestMavenRefusedUploadKeepsMetadata(t *testing.T) {
	f := newUploadFixture(t)
	put := func(filename, body string, legacy bool) int {
		ctx, resp := f.request("/upload", body)
		if legacy {
			ctx.Req.Form.Set("use_legacy_package_name", "true")
		}
		ctx.SetPathParam("*", "r7/art/1.0.0/"+filename)
		maven.UploadPackageFile(ctx)
		return resp.Code
	}
	pom := func(name string) string {
		return "<project><groupId>r7</groupId><artifactId>art</artifactId><name>" + name + "</name></project>"
	}
	require.Equal(t, 201, put("art.pom", pom("original"), true))
	before := f.version(packages_model.TypeMaven, "r7-art").MetadataJSON
	require.Contains(t, before, "original")
	require.Len(t, f.events(), 1)
	assertOriginal := func() {
		require.Equal(t, before, f.version(packages_model.TypeMaven, "r7-art").MetadataJSON)
		_, err := packages_model.GetPackageByName(t.Context(), f.owner.ID, packages_model.TypeMaven, "r7:art")
		require.ErrorIs(t, err, packages_model.ErrPackageNotExist)
		require.Len(t, f.events(), 1)
	}
	rejected := pom("duplicate")
	require.Equal(t, 409, put("art.pom", rejected, false))
	assertOriginal()
	rejectedHash := fmt.Sprintf("%x", sha256.Sum256([]byte(rejected)))
	exists, err := packages_module.NewContentStore().OptionalSize(packages_module.BlobHash256Key(rejectedHash))
	require.NoError(t, err)
	require.False(t, exists.Has(), "duplicate upload left a blob in storage")
	require.Equal(t, 400, put("art.pom.sha256", "bad", false))
	assertOriginal()
	t.Run("quota", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.Packages.LimitSizeMaven, int64(1)))
		require.Equal(t, 403, put("new.pom", pom("overquota"), false))
	})
	assertOriginal()
	require.Equal(t, 200, put("art.pom.sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(pom("original")))), false))
	require.Equal(t, before, f.version(packages_model.TypeMaven, "r7:art").MetadataJSON)
	require.Len(t, f.events(), 1, "a checksum stores no file")
	require.Equal(t, 201, put("new.pom", pom("replacement"), false))
	require.Contains(t, f.version(packages_model.TypeMaven, "r7:art").MetadataJSON, "replacement")
	require.Len(t, f.events(), 2)
}

func TestConanRefusedUploadKeepsMetadata(t *testing.T) {
	f := newUploadFixture(t)
	put := func(author string) int {
		ctx, resp := f.request("/upload", "author = \""+author+"\"\n")
		for k, v := range map[string]string{"name": "r7", "version": "1.0.0", "user": "team", "channel": "stable", "filename": "conanfile.py"} {
			ctx.SetPathParam(k, v)
		}
		conan.ExtractPathParameters(ctx)
		conan.UploadRecipeFile(ctx)
		return resp.Code
	}
	require.Equal(t, 201, put("first"))
	v := f.version(packages_model.TypeConan, "r7")
	before := v.MetadataJSON
	files, err := packages_model.GetFilesByVersionID(t.Context(), v.ID)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Contains(t, before, "first")
	t.Run("quota", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.Packages.LimitSizeConan, int64(1)))
		require.Equal(t, 403, put("overquota"))
	})
	require.Equal(t, before, f.version(packages_model.TypeConan, "r7").MetadataJSON)
	remaining, err := packages_model.GetFilesByVersionID(t.Context(), v.ID)
	require.NoError(t, err)
	require.Equal(t, files, remaining)
	require.Len(t, f.events(), 1)
	require.Equal(t, 201, put("second"))
	require.Contains(t, f.version(packages_model.TypeConan, "r7").MetadataJSON, "second")
	require.Len(t, f.events(), 2)
}

func TestGroupTokenNpmLocalRepositoryRefused(t *testing.T) {
	f := newUploadFixture(t)
	body := fmt.Sprintf(`{"versions":{"1.0.0":{"name":"r7","version":"1.0.0","repository":{"url":%q},"dist":{"integrity":"sha1-EfatjsUqKYSrqv18O1FlA3hcIHI="}}},"_attachments":{"r7-1.0.0.tgz":{"data":"eA=="}}}`, strings.TrimSuffix(setting.AppURL, "/")+"/org3/repo3.git")
	ctx, resp := f.request("/npm", body)
	npm.UploadPackage(ctx)
	require.Equal(t, 403, resp.Code)
	require.Contains(t, resp.Body.String(), "no permission")
	_, err := packages_model.GetPackageByName(t.Context(), f.owner.ID, packages_model.TypeNpm, "r7")
	require.ErrorIs(t, err, packages_model.ErrPackageNotExist)
	require.Empty(t, f.events())
}
