// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: BR-IAM-02-006

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Inert markers. Assertions on them are booleans only, so a failure prints no value.
const (
	slithubStoredMarker = "fakestoredmarker" // secret-scan:fixture
	slithubTypedMarker  = "faketypedmarker"  // secret-scan:fixture
	slithubDNMarker     = "cn=fakednmarker"
)

func slithubCAFile(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "s45b test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	name := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return name
}

func slithubStoredSource(t *testing.T, name string, typ auth.Type, caFile, password string) *auth.Source {
	src := &auth.Source{Type: typ, Name: name, Cfg: &ldap.Source{
		Name: name, Host: "ldap.test", Port: 636, SecurityProtocol: ldap.SecurityProtocolLDAPS, BindDN: slithubDNMarker,
		BindPassword: password, UserDN: "uid=%s,dc=test", UserBase: "dc=test", SlithubTLSCAFile: caFile,
	}}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	return src
}

// slithubPostEdit posts the edit form with the stored connection values and answers the status code.
func slithubPostEdit(t *testing.T, src *auth.Source, typ auth.Type, port int, caFile, password string) int {
	id := strconv.FormatInt(src.ID, 10)
	ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/"+id, &forms.AuthenticationForm{
		Type: int(typ), Name: src.Name, Host: "ldap.test", Port: port, SecurityProtocol: 1, BindDN: slithubDNMarker,
		BindPassword: password, UserDN: "uid=%s,dc=test", UserBase: "dc=test", SlithubTLSCAFile: caFile,
	}, nil)
	ctx.SetPathParam("authid", id)
	EditAuthSourcePost(ctx)
	return resp.Code
}

func slithubReload(t *testing.T, src *auth.Source) *ldap.Source {
	return unittest.AssertExistsAndLoadBean(t, &auth.Source{ID: src.ID}).Cfg.(*ldap.Source)
}

// TestCAChangeAsksForTheBindPassword: a new CA setting changes who may receive the stored bind password, so a web
// edit that changes it, clearing included, needs the password typed again.
func TestCAChangeAsksForTheBindPassword(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	oldCA, newCA := slithubCAFile(t), slithubCAFile(t)
	for name, tc := range map[string]struct {
		storedCA, postedCA, stored, typed string
		saved                             bool
	}{
		"replaced":           {oldCA, newCA, slithubStoredMarker, "", false},
		"cleared":            {oldCA, "", slithubStoredMarker, "", false},
		"added":              {"", newCA, slithubStoredMarker, "", false},
		"unchanged":          {oldCA, oldCA, slithubStoredMarker, "", true},
		"typed again":        {oldCA, newCA, slithubStoredMarker, slithubTypedMarker, true},
		"cleared with typed": {oldCA, "", slithubStoredMarker, slithubTypedMarker, true},
		"nothing stored":     {oldCA, newCA, "", "", true},
	} {
		src := slithubStoredSource(t, "s45b-ca-"+name, auth.LDAP, tc.storedCA, tc.stored)
		code := slithubPostEdit(t, src, auth.LDAP, 636, tc.postedCA, tc.typed)
		got := slithubReload(t, src)
		wantCode, wantCA, wantPassword := http.StatusOK, tc.storedCA, tc.stored
		if tc.saved {
			wantCode, wantCA = http.StatusSeeOther, tc.postedCA
			if tc.typed != "" {
				wantPassword = tc.typed
			}
		}
		assert.Equal(t, wantCode, code, name)
		assert.Equal(t, wantCA, got.SlithubTLSCAFile, name)
		assert.True(t, got.BindPassword == wantPassword, "%s: stored password", name)
	}
}

// TestSimpleAuthStoresNoBindCredential: the simple-auth type shows no bind DN or password field, so it stores
// neither, whatever the posted form holds (the new page keeps the hidden fields of the other type). On New the same
// holds for the other type-only controls of both LDAP types (D13, A-284); Edit is the control.
func TestSimpleAuthStoresNoBindCredential(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// every LDAP control of both types is posted, as the New page does (hidden controls stay enabled, D13); the
	// active type keeps its own, the inactive type's are dropped, the shared user base stays
	for name, typ := range map[string]auth.Type{"s45b-new-simple": auth.DLDAP, "s45b-new-binddn": auth.LDAP} {
		ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/new", &forms.AuthenticationForm{
			Type: int(typ), Name: name, Host: "ldap.test", Port: 636, SecurityProtocol: 1, BindDN: slithubDNMarker,
			BindPassword: slithubTypedMarker, UserDN: "uid=%s,dc=test", UserBase: "dc=test",
			AttributesInBind: true, IsSyncEnabled: true, UsePagedSearch: true, SearchPageSize: 50,
		}, nil)
		NewAuthSourcePost(ctx)
		require.Equal(t, http.StatusSeeOther, resp.Code, name)
		stored := unittest.AssertExistsAndLoadBean(t, &auth.Source{Name: name})
		got := stored.Cfg.(*ldap.Source)
		bind := typ == auth.LDAP
		assert.True(t, (got.BindDN == slithubDNMarker) == bind, "%s: bind DN", name)
		assert.True(t, (got.BindPassword == slithubTypedMarker) == bind, "%s: password", name)
		assert.True(t, bind || got.BindDN == "" && got.BindPassword == "", "%s: empty", name)
		assert.Equal(t, bind, got.AttributesInBind, "%s: attributes in bind", name)
		assert.Equal(t, bind, stored.IsSyncEnabled, "%s: sync", name)
		assert.Equal(t, bind, got.UsePagedSearch(), "%s: paged search", name)
		assert.Equal(t, map[bool]uint32{true: 50}[bind], got.SearchPageSize, "%s: page size", name)
		assert.Equal(t, map[bool]string{false: "uid=%s,dc=test"}[bind], got.UserDN, "%s: user DN", name)
		assert.Equal(t, "dc=test", got.UserBase, "%s: user base", name)
	}

	// control: Edit stays as it was (A-284). It stores what was posted for the stored type, and the New-only rule
	// does not reach it
	for name, typ := range map[string]auth.Type{"s45b-edit-simple-boxes": auth.DLDAP, "s45b-edit-binddn-boxes": auth.LDAP} {
		edited := slithubStoredSource(t, name, typ, "", "")
		editID := strconv.FormatInt(edited.ID, 10)
		editCtx, editResp := slithubAdminCtx(t, "POST /-/admin/auths/"+editID, &forms.AuthenticationForm{
			Type: int(typ), Name: name, Host: "ldap.test", Port: 636, SecurityProtocol: 1, UserDN: "uid=%s,dc=test",
			UserBase: "dc=test", AttributesInBind: true, IsSyncEnabled: true, UsePagedSearch: true, SearchPageSize: 50,
		}, nil)
		editCtx.SetPathParam("authid", editID)
		EditAuthSourcePost(editCtx)
		require.Equal(t, http.StatusSeeOther, editResp.Code, name)
		stored := unittest.AssertExistsAndLoadBean(t, &auth.Source{ID: edited.ID})
		got := stored.Cfg.(*ldap.Source)
		assert.True(t, got.AttributesInBind && stored.IsSyncEnabled, "%s: boxes", name)
		assert.Equal(t, uint32(50), got.SearchPageSize, "%s: page size", name)
		assert.Equal(t, "uid=%s,dc=test", got.UserDN, "%s: user DN", name)
		assert.Equal(t, "dc=test", got.UserBase, "%s: user base", name)
	}

	// an edit of a simple-auth source: an older row that holds credentials loses them, also when the port changes
	// (there is no field to type a password into), and the posted type does not decide
	for name, posted := range map[string]auth.Type{"s45b-edit-simple": auth.DLDAP, "s45b-edit-forged": auth.LDAP} {
		src := slithubStoredSource(t, name, auth.DLDAP, "", slithubStoredMarker)
		assert.Equal(t, http.StatusSeeOther, slithubPostEdit(t, src, posted, 1636, "", ""), name)
		got := slithubReload(t, src)
		assert.Equal(t, 1636, got.Port, name)
		assert.True(t, got.BindDN == "" && got.BindPassword == "", "%s: empty", name)

		assert.Equal(t, http.StatusSeeOther, slithubPostEdit(t, src, posted, 1636, "", slithubTypedMarker), name)
		got = slithubReload(t, src)
		assert.True(t, got.BindDN == "" && got.BindPassword == "", "%s: typed password", name)
	}
}
