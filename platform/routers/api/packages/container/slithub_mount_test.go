// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package container // slithub: BR-ORG-04-018

import (
	gocontext "context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	container_model "gitea.dev/models/packages/container"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"
	slithub_registrygate "gitea.dev/services/slithub/registrygate"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mountIn        = "192.0.2.7"
	mountList      = "192.0.2.0/24"
	privateSource  = "privated_org/app"
	privateOrgID   = int64(23)
	mountMemberID  = int64(5) // a member of organisation 23
	mountOutsideID = int64(8) // not a member
)

type mountCall struct {
	doer   *user_model.User
	owner  *user_model.User // destination
	image  string
	form   url.Values
	body   string
	addr   string
	data   map[string]any
	behind bool // call the handler behind the assignment and the image gate
}

func mountUser(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

// runMount sends a blob upload POST through the package assignment, the real ImageGate and PostBlobsUploads.
func runMount(t *testing.T, c mountCall) (*context.Context, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(http.MethodPost, "/v2/"+c.owner.LowerName+"/"+c.image+"/blobs/uploads?"+c.form.Encode(), strings.NewReader(c.body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req = req.WithContext(slithub_ipallow.WithAddr(reqctx.NewRequestContextForTest(t), c.addr))
	resp := httptest.NewRecorder()
	base := context.NewBaseContext(resp, req)
	base.Locale = &translation.MockLocale{}
	ctx := context.NewWebContext(base, &contexttest.MockRender{}, nil)
	ctx.SetContextValue(chi.RouteCtxKey, chi.NewRouteContext())
	ctx.SetPathParam("username", c.owner.LowerName)
	ctx.SetPathParam("image", c.image)
	ctx.Doer, ctx.IsSigned, ctx.ContextUser = c.doer, true, c.owner
	for k, v := range c.data {
		ctx.Data[k] = v
	}
	if c.behind {
		ctx.Package = &context.Package{Owner: c.owner, AccessMode: perm.AccessModeOwner}
		PostBlobsUploads(ctx)
		return ctx, resp
	}
	context.PackageAssignment()(ctx)
	if !ctx.Written() {
		slithub_registrygate.ImageGate(ctx)
	}
	if !ctx.Written() {
		PostBlobsUploads(ctx)
	}
	return ctx, resp
}

func digestOf(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// seed stores data as a blob of owner/image through the single POST upload.
func seed(t *testing.T, ownerID int64, image, data string) string {
	owner := mountUser(t, ownerID)
	_, resp := runMount(t, mountCall{doer: owner, owner: owner, image: image, form: url.Values{"digest": {digestOf(data)}}, body: data, behind: true})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	return digestOf(data)
}

func mountForm(digest, from string) url.Values {
	v := url.Values{"mount": {digest}}
	if from != "" {
		v.Set("from", from)
	}
	return v
}

// rows counts the packages, versions and files of owner: a refusal must leave all three as they were.
func rows(t *testing.T, ownerID int64) [3]int64 {
	var out [3]int64
	var err error
	out[0], err = db.GetEngine(t.Context()).Where("owner_id = ?", ownerID).Count(new(packages_model.Package))
	require.NoError(t, err)
	out[1], err = db.GetEngine(t.Context()).Join("INNER", "package", "package.id = package_version.package_id").
		Where("package.owner_id = ?", ownerID).Count(new(packages_model.PackageVersion))
	require.NoError(t, err)
	out[2], err = db.GetEngine(t.Context()).Join("INNER", "package_version", "package_version.id = package_file.version_id").
		Join("INNER", "package", "package.id = package_version.package_id").Where("package.owner_id = ?", ownerID).Count(new(packages_model.PackageFile))
	require.NoError(t, err)
	return out
}

func prepareMount(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_ipallow_model.Entry), new(slithub_ssoenforce_model.Enforcement)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	slithub_ipallow.ResetCache()
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(gocontext.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		_, _ = db.GetEngine(gocontext.Background()).Where("1=1").Delete(new(slithub_ssoenforce_model.Enforcement))
		slithub_ipallow.ResetCache()
		slithub_ssoenforce_model.ResetCache()
		grouptree.Replace(nil, nil, nil)
	})
}

func listOwner(t *testing.T, ownerID int64) {
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: ownerID, CIDR: mountList, CreatedBy: 1}))
	slithub_ipallow.ResetCache()
}

func unlist(t *testing.T) {
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
	require.NoError(t, err)
	slithub_ipallow.ResetCache()
}

const deniedMessage = "rule mount_source_policy"

// TestMountNeedsSourceRead (contract S47 4.11): the mount passes the source's address and SSO rules.
func TestMountNeedsSourceRead(t *testing.T) {
	prepareMount(t)
	digest := seed(t, privateOrgID, "app", "s47 source read")
	member, admin := mountUser(t, mountMemberID), mountUser(t, 1)
	mount := func(doer *user_model.User, image, digest, from, addr string) *httptest.ResponseRecorder {
		_, resp := runMount(t, mountCall{doer: doer, owner: doer, image: image, form: mountForm(digest, from), addr: addr})
		return resp
	}
	refused := func(doer *user_model.User, addr, msg string) string {
		before := rows(t, doer.ID)
		resp := mount(doer, "refused", digest, privateSource, addr)
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", msg, resp.Body.String())
		assert.Contains(t, resp.Body.String(), deniedMessage, msg)
		assert.NotContains(t, resp.Body.String(), "privated_org", msg)
		assert.Equal(t, before, rows(t, doer.ID), msg)
		return resp.Body.String()
	}

	assert.Equal(t, http.StatusCreated, mount(member, "open", digest, privateSource, "").Code, "no rule on the source")

	listOwner(t, privateOrgID)
	present := refused(member, "", "only the source's address rule refuses")
	before := rows(t, member.ID)
	absent := mount(member, "refused", digestOf("not stored"), privateSource, "")
	assert.Equal(t, http.StatusForbidden, absent.Code)
	assert.Equal(t, present, absent.Body.String(), "present and absent digest give the same answer")
	assert.Equal(t, before, rows(t, member.ID))
	refused(admin, "", "a site administrator outside the source's list")
	assert.Equal(t, http.StatusCreated, mount(member, "inside", digest, privateSource, mountIn).Code, "both satisfied")
	unlist(t)

	require.NoError(t, db.Insert(t.Context(), &slithub_ssoenforce_model.Enforcement{OwnerID: privateOrgID, EnforcedUnix: time.Now().Unix()}))
	slithub_ssoenforce_model.ResetCache()
	refused(member, "", "only the SSO authorization for the source is missing")
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_ssoenforce_model.Enforcement))
	require.NoError(t, err)
	slithub_ssoenforce_model.ResetCache()

	grouptree.Replace([]grouptree.Node{{OrgID: privateOrgID, ParentID: 3, Segment: "privated_org", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	listOwner(t, 3)
	refused(member, "", "the list of an ancestor of the source")
	unlist(t)
	grouptree.Replace(nil, nil, nil)

	listOwner(t, member.ID)
	before = rows(t, member.ID)
	resp := mount(member, "own-refused", digest, privateSource, "")
	assert.Equal(t, http.StatusForbidden, resp.Code, "the destination refuses while the source passes")
	assert.NotContains(t, resp.Body.String(), deniedMessage, "the destination's own answer")
	assert.Equal(t, before, rows(t, member.ID))
	unlist(t)

	same := seed(t, member.ID, "base", "s47 same owner")
	assert.Equal(t, http.StatusCreated, mount(member, "copy", same, member.LowerName+"/base", "").Code, "same owner, other image")
}

// TestMountBindsSelectedSource (contract S47 4.11): one owner and one image serve the decision and the lookup.
func TestMountBindsSelectedSource(t *testing.T) {
	prepareMount(t)
	member, outsider := mountUser(t, mountMemberID), mountUser(t, mountOutsideID)
	shared := seed(t, privateOrgID, "app", "s47 shared bytes")
	seed(t, 2, "app", "s47 shared bytes")
	other := seed(t, 2, "two", "s47 sibling only")
	nested := seed(t, 2, "team/app/base", "s47 nested")

	mount := func(doer *user_model.User, image string, form url.Values) *httptest.ResponseRecorder {
		_, resp := runMount(t, mountCall{doer: doer, owner: doer, image: image, form: form})
		return resp
	}
	noSource := func(doer *user_model.User, image string, form url.Values, msg string) {
		before := rows(t, doer.ID)
		resp := mount(doer, image, form)
		assert.Equal(t, http.StatusAccepted, resp.Code, "%s: %s", msg, resp.Body.String())
		assert.Equal(t, before, rows(t, doer.ID), msg)
	}

	noSource(member, "x", mountForm(other, "user2/app"), "an image that does not hold the digest is not served from its sibling")
	noSource(member, "x", mountForm(nested, "user2/team"), "a nested name is matched whole")
	assert.Equal(t, http.StatusCreated, mount(member, "nested", mountForm(nested, "user2/team/app/base")).Code)

	listOwner(t, privateOrgID)
	resp := mount(member, "x", mountForm(shared, privateSource))
	assert.Equal(t, http.StatusForbidden, resp.Code, "a readable copy elsewhere does not authorize a refused source")
	noSource(outsider, "x", mountForm(shared, privateSource), "nor a concealed one")
	unlist(t)

	own := seed(t, member.ID, "dst", "s47 destination own")
	assert.Equal(t, http.StatusCreated, mount(member, "dst", mountForm(own, "")).Code, "absent from: the destination's own blob")
	assert.Equal(t, http.StatusCreated, mount(member, "dst", mountForm(own, "  ")).Code, "blanks behave as absent")
	noSource(member, "dst", mountForm(nested, ""), "absent from: no search in another image or owner")
	noSource(member, "dst", mountForm(nested, "  "), "blanks: the same")
	for _, from := range []string{"noslash", "/app", "user2/", "no-such-owner/app"} {
		noSource(member, "dst", mountForm(own, from), "an unusable explicit source never falls back: "+from)
	}
	theirs := seed(t, outsider.ID, "dst", "s47 outsider own")
	noSource(outsider, "dst", mountForm(theirs, privateSource), "a private owner unknown to the caller")

	data := "s47 client bytes"
	before := rows(t, member.ID)
	resp = mount(member, "upload", url.Values{"mount": {digestOf(data)}, "from": {"no-such-owner/app"}, "digest": {digestOf("other")}})
	assert.Equal(t, http.StatusBadRequest, resp.Code, "a wrong digest is refused")
	assert.Equal(t, before, rows(t, member.ID))
	_, resp = runMount(t, mountCall{doer: member, owner: member, image: "upload", body: data,
		form: url.Values{"mount": {digestOf(data)}, "from": {"no-such-owner/app"}, "digest": {digestOf(data)}}})
	assert.Equal(t, http.StatusCreated, resp.Code, "the single POST stores the client's bytes")
}

// TestMountDeployTokens (contract S47 4.11, S43b P22 and P24).
func TestMountDeployTokens(t *testing.T) {
	prepareMount(t)
	grouptree.Replace([]grouptree.Node{{OrgID: privateOrgID, ParentID: 3, Segment: "privated_org", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	digest := seed(t, privateOrgID, "app", "s47 deploy token")
	org3 := mountUser(t, 3)
	group := func(name, scopes string) *user_model.User {
		key, err := slithub_deploytoken_model.NewGroupToken(t.Context(), 3, name, perm.AccessModeNone, &slithub_deploytoken_model.Side{Scopes: scopes})
		require.NoError(t, err)
		return user_model.NewDeployKeyUserWithKeyID(key.ID)
	}
	write := map[string]any{"ApiTokenScope": auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage)}
	token := group("s47-write", "write_container_registry")
	mount := func(doer, owner *user_model.User, image, from, addr string) *httptest.ResponseRecorder {
		_, resp := runMount(t, mountCall{doer: doer, owner: owner, image: image, form: mountForm(digest, from), addr: addr, data: write})
		return resp
	}

	listOwner(t, privateOrgID)
	before := rows(t, org3.ID)
	resp := mount(token, org3, "img", privateSource, "")
	assert.Equal(t, http.StatusForbidden, resp.Code, "a narrower list of the subgroup: %s", resp.Body.String())
	assert.Contains(t, resp.Body.String(), deniedMessage)
	assert.Equal(t, before, rows(t, org3.ID))
	for _, from := range []string{"user2/app", "limited_org/app", ""} {
		assert.Equal(t, http.StatusUnauthorized, mount(token, org3, "img", from, mountIn).Code, "from %q as in S43b", from)
	}
	assert.Equal(t, before, rows(t, org3.ID))
	assert.Equal(t, http.StatusCreated, mount(token, org3, "img", privateSource, mountIn).Code, "inside the reach and the list")

	ctx, _ := runMount(t, mountCall{doer: group("s47-read", "read_container_registry"), owner: org3, image: "img", form: url.Values{}, addr: mountIn})
	assert.Less(t, ctx.Package.AccessMode, perm.AccessModeWrite, "a read-only token has no write on the destination")

	key, err := deploykey_model.AddDeployKeyToken(t.Context(), 1, "s47-project", perm.AccessModeNone)
	require.NoError(t, err)
	require.NoError(t, slithub_deploytoken_model.Insert(t.Context(), &slithub_deploytoken_model.Side{KeyID: key.ID, Scopes: "write_container_registry"}))
	theirs, err := packages_model.TryInsertPackage(t.Context(), &packages_model.Package{OwnerID: 2, Type: packages_model.TypeContainer, Name: "s47-theirs", LowerName: "s47-theirs"})
	require.NoError(t, err)
	require.NoError(t, packages_model.SetRepositoryLink(t.Context(), theirs.ID, 2))
	user2 := mountUser(t, 2)
	assert.Equal(t, http.StatusUnauthorized, mount(user_model.NewDeployKeyUserWithKeyID(key.ID), user2, "s47-new", "user2/s47-theirs", mountIn).Code, "a project token on another project's image")
}

// TestMountCredentialLimits (contract S47 4.11): the credential limits what the doer may read at the source.
func TestMountCredentialLimits(t *testing.T) {
	prepareMount(t)
	digest := seed(t, privateOrgID, "app", "s47 credential")
	member := mountUser(t, mountMemberID)
	mount := func(image string, data map[string]any, addr string, behind bool) *httptest.ResponseRecorder {
		_, resp := runMount(t, mountCall{doer: member, owner: member, image: image, form: mountForm(digest, privateSource), data: data, addr: addr, behind: behind})
		return resp
	}
	noMount := func(image string, data map[string]any, behind bool, want int, msg string) {
		before := rows(t, member.ID)
		resp := mount(image, data, "", behind)
		assert.Equal(t, want, resp.Code, "%s: %s", msg, resp.Body.String())
		assert.Equal(t, before, rows(t, member.ID), msg)
	}
	publicOnly := map[string]any{"ApiTokenScope": auth_model.AccessTokenScope("public-only,write:package")}

	t.Run("compound: public-only and an address refusal", func(t *testing.T) {
		listOwner(t, privateOrgID)
		defer unlist(t)
		noMount("compound", publicOnly, false, http.StatusAccepted, "the answer of an unknown source")
		assert.Equal(t, http.StatusForbidden, mount("compound", nil, "", false).Code, "an unrestricted credential: 403")
	})

	t.Run("injected: token restricted to the destination owner", func(t *testing.T) {
		require.NoError(t, db.Insert(t.Context(), &slithub_tokenscope_model.Restriction{TokenID: 9047, OwnerID: member.ID}))
		noMount("restricted", map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:9047"}, true, http.StatusAccepted, "no source")
		assert.Equal(t, http.StatusCreated, mount("restricted", nil, "", true).Code, "the control in the same harness")
	})

	t.Run("injected: an OAuth grant the source has not approved", func(t *testing.T) {
		defer test.MockVariableValue(&slithub_registrygate.SourceOAuthCheck, func(gocontext.Context, map[string]any, *user_model.User, *user_model.User, bool) (int, string) {
			return http.StatusForbidden, "not approved"
		})()
		noMount("oauth", nil, true, http.StatusForbidden, "a source the doer may know")
	})

	t.Run("injected: the second OAuth check answers 404", func(t *testing.T) {
		defer test.MockVariableValue(&slithub_registrygate.SourceOAuthCheck, func(gocontext.Context, map[string]any, *user_model.User, *user_model.User, bool) (int, string) {
			return http.StatusNotFound, "Not Found"
		})()
		noMount("oauth", nil, true, http.StatusAccepted, "as an unknown source")
	})

	assert.Equal(t, http.StatusCreated, mount("control", nil, "", false).Code, "the same doer with an unrestricted credential")
}

// TestMountBlobLookupFails (contract S47 4.11): a missing blob follows the upload path, any other error is a fixed 500.
func TestMountBlobLookupFails(t *testing.T) {
	prepareMount(t)
	member := mountUser(t, mountMemberID)
	run := func(lookupErr error) *httptest.ResponseRecorder {
		defer test.MockVariableValue(&mountSourceBlob, func(*context.Context, *container_model.BlobSearchOptions) (*packages_model.PackageFileDescriptor, error) {
			return nil, lookupErr
		})()
		_, resp := runMount(t, mountCall{doer: member, owner: member, image: "lookup", form: mountForm(digestOf("x"), privateSource)})
		return resp
	}
	uploads := func() int64 {
		n, err := db.GetEngine(t.Context()).Count(new(packages_model.PackageBlobUpload))
		require.NoError(t, err)
		return n
	}
	assert.Equal(t, http.StatusAccepted, run(container_model.ErrContainerBlobNotExist).Code)

	before, beforeUploads := rows(t, member.ID), uploads()
	resp := run(errors.New("lookup failed"))
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, resp.Body.String(), "the mount source could not be checked")
	assert.NotContains(t, resp.Body.String(), "lookup failed")
	assert.Equal(t, before, rows(t, member.ID))
	assert.Equal(t, beforeUploads, uploads(), "no upload row")
}
