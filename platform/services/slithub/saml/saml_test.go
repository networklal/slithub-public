// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/models/slithub/gpgkeystate"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/auth/source/oauth2"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/contexttest"
	slithub_directory "gitea.dev/services/slithub/directory"
	slithub_gpgkey "gitea.dev/services/slithub/gpgkey"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func prepare(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "saml-service-test-key"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	t.Helper()
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func metadataXML(t *testing.T) string {
	t.Helper()
	certPEM, _, err := saml_source.GenerateSPKeyPair("idp", 30)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(certPEM))
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(block.Bytes) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>` +
		`</IDPSSODescriptor></EntityDescriptor>`
}

func newSAMLSource(t *testing.T, name string) *auth.Source {
	t.Helper()
	src, err := CreateSource(t.Context(), user_model.NewCliUser(), name, metadataXML(t), false)
	require.NoError(t, err)
	return src
}

func link(t *testing.T, u *user_model.User, src *auth.Source, nameID string) {
	t.Helper()
	require.NoError(t, user_model.LinkExternalToUser(t.Context(), u, &user_model.ExternalLoginUser{ExternalID: nameID, UserID: u.ID, LoginSourceID: src.ID, Provider: src.Name}))
}

func sshKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(k))) + " saml-user"
}

func gpgKey(t *testing.T, email string) string {
	t.Helper()
	e, err := openpgp.NewEntity("Saml User", "", email, nil)
	require.NoError(t, err)
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, e.Serialize(w))
	require.NoError(t, w.Close())
	return buf.String()
}

func TestResolveMatchesLoweredNameID(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	link(t, u, src, "p-abc")
	ctx, _ := contexttest.MockContext(t, "/user/saml/corp/acs")
	outcome, got, _, err := Resolve(ctx, src, &Identity{NameID: "p-abc", Email: "x@example.com"})
	require.NoError(t, err)
	assert.Equal(t, OutcomeSignIn, outcome)
	assert.Equal(t, u.ID, got.ID)
}

func TestResolveCreatesManagedUser(t *testing.T) {
	prepare(t)
	t.Cleanup(test.MockVariableValue(&setting.OAuth2Client.EnableAutoRegistration, true))
	src := newSAMLSource(t, "corp")
	ctx, _ := contexttest.MockContext(t, "/user/saml/corp/acs")
	id := &Identity{NameID: "p-new", Email: "saml-new@example.com", Username: "saml-new", FullName: "Saml New", Attributes: map[string]string{"full_name": "Saml New", "projects_limit": "5"}}

	outcome, _, _, err := Resolve(ctx, src, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLink, outcome, "auto-registration not listed for the source")

	require.NoError(t, slithub_directory.SetSourceOptions(t.Context(), user_model.NewCliUser(), src.ID, optional.None[bool](), optional.Some(true)))
	outcome, u, g, err := Resolve(ctx, src, id)
	require.NoError(t, err)
	require.Equal(t, OutcomeCreate, outcome)
	assert.Equal(t, auth.SAML, u.LoginType)
	assert.Equal(t, src.ID, u.LoginSource)
	assert.Equal(t, "p-new", u.LoginName)
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	require.NoError(t, LinkCreated(ctx, src, u, g))
	_, has, err := user_model.GetExternalLogin(t.Context(), src.ID, "p-new")
	require.NoError(t, err)
	assert.True(t, has)
	u = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
	assert.Equal(t, "Saml New", u.FullName)
	assert.Equal(t, 5, u.MaxRepoCreation)
}

func TestResolveRefusesForeignLink(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	link(t, owner, src, "p-held")
	ctx, resp := contexttest.MockContext(t, "/user/saml/corp/acs")
	contexttest.LoadUser(t, ctx, 2)
	outcome, _, _, err := Resolve(ctx, src, &Identity{NameID: "p-held", Email: "x@example.com"})
	require.NoError(t, err)
	assert.Equal(t, OutcomeDone, outcome)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, "/user/settings/security", resp.Header().Get("Location"))
	l, has, err := user_model.GetExternalLogin(t.Context(), src.ID, "p-held")
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, owner.ID, l.UserID)
}

func TestMarkLinkPageUserSAMLOnly(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	oauth := &auth.Source{Type: auth.OAuth2, Name: "corp-oauth", IsActive: false, Cfg: &oauth2.Source{}}
	require.NoError(t, auth.CreateSource(t.Context(), oauth))
	ctx, _ := contexttest.MockContext(t, "/user/link_account_signup")

	u := &user_model.User{LoginType: auth.OAuth2, LoginSource: src.ID}
	MarkLinkPageUser(ctx, u)
	assert.Equal(t, auth.SAML, u.LoginType)
	assert.EqualValues(t, 64, u.LoginType)

	u = &user_model.User{LoginType: auth.OAuth2, LoginSource: oauth.ID}
	MarkLinkPageUser(ctx, u)
	assert.EqualValues(t, 6, u.LoginType)
}

func TestSyncManagedOnlyForManaged(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	key, gpg := sshKey(t), gpgKey(t, "saml-managed@example.com")
	// a second key naming an email the user does not own is skipped before the transaction; the sync still succeeds
	attrs := map[string]any{"full_name": "Saml User", "ssh_keys": key, "gpg_keys": gpg + gpgKey(t, "stranger@example.com"), "can_create_group": "false", "projects_limit": "5"}

	plain := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	link(t, plain, src, "p-linked")
	require.NoError(t, SyncManaged(t.Context(), src, plain, attrs))
	assert.Equal(t, plain.FullName, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).FullName)
	assert.Empty(t, events(t, ActionManagedSync))

	u := &user_model.User{Name: "saml-managed", Email: "saml-managed@example.com", LoginType: auth.SAML, LoginSource: src.ID, LoginName: "p-managed", AllowCreateOrganization: true}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	require.NoError(t, SyncManaged(t.Context(), src, u, attrs))
	got := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
	assert.Equal(t, "Saml User", got.FullName)
	assert.False(t, got.AllowCreateOrganization)
	assert.Equal(t, 5, got.MaxRepoCreation)
	keys, err := db.Find[asymkey_model.PublicKey](t.Context(), asymkey_model.FindPublicKeyOptions{OwnerID: u.ID, LoginSourceID: src.ID})
	require.NoError(t, err)
	assert.Len(t, keys, 1)
	gpgs, err := db.Find[asymkey_model.GPGKey](t.Context(), asymkey_model.FindGPGKeyOptions{OwnerID: u.ID})
	require.NoError(t, err)
	assert.Len(t, gpgs, 1)
	es := events(t, ActionManagedSync)
	require.Len(t, es, 1)
	assert.Equal(t, user_model.AuthSourceUserID, es[0].ActorID)

	require.NoError(t, SyncManaged(t.Context(), src, got, attrs))
	assert.Len(t, events(t, ActionManagedSync), 1, "no event when nothing changed")
}

// TestSyncManagedGPGKeysOnProfile: BR-IAM-03-003 #5 GPG keys of the assertion appear on the managed user profile. The
// profile list GET /api/v1/users/{name}/gpg_keys reads db.FindAndCount with FindGPGKeyOptions{OwnerID}
// (routers/api/v1/user/gpg_key.go listGPGKeys); the same query is asserted here (contract X11c 4.7).
func TestSyncManagedGPGKeysOnProfile(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	gpg := gpgKey(t, "saml-gpg@example.com")
	ents, err := asymkey_model.CheckArmoredGPGKeyString(gpg)
	require.NoError(t, err)
	u := &user_model.User{Name: "saml-gpg", Email: "saml-gpg@example.com", LoginType: auth.SAML, LoginSource: src.ID, LoginName: "p-gpg"}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	require.NoError(t, SyncManaged(t.Context(), src, u, map[string]any{"gpg_keys": gpg}))

	keys, total, err := db.FindAndCount[asymkey_model.GPGKey](t.Context(), asymkey_model.FindGPGKeyOptions{OwnerID: u.ID})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	require.Len(t, keys, 1)
	assert.Equal(t, ents[0].PrimaryKey.KeyIdString(), keys[0].KeyID, "the profile list returns the key ID of the assertion")
}

func TestChangeNameIDUniqueAndAudited(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	link(t, u, src, "p-old")
	link(t, other, src, "p-other")

	_, err := ChangeNameID(t.Context(), u, u, src.ID, "q-new")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = ChangeNameID(t.Context(), admin, u, src.ID, "a@b.c")
	assert.ErrorContains(t, err, "rule name_id_not_email")
	_, err = ChangeNameID(t.Context(), admin, u, src.ID, " ")
	assert.ErrorContains(t, err, "rule name_id_required")
	_, err = ChangeNameID(t.Context(), admin, u, src.ID, "P-Other")
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	_, err = ChangeNameID(t.Context(), admin, u, 999, "q-new")
	assert.ErrorIs(t, err, util.ErrNotExist)

	id, err := ChangeNameID(t.Context(), admin, u, src.ID, "Q-New")
	require.NoError(t, err)
	assert.Equal(t, "q-new", id.NameID)
	_, has, err := user_model.GetExternalLogin(t.Context(), src.ID, "q-new")
	require.NoError(t, err)
	assert.True(t, has)
	es := events(t, ActionNameIDChange)
	require.Len(t, es, 1)
	assert.Equal(t, map[string]any{"source": "corp", "name_id": "p-old"}, audit_model.DecodeMetadata(es[0].Metadata)["before"])
}

func TestListIdentitiesPaged(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	a, b := newSAMLSource(t, "corp-a"), newSAMLSource(t, "corp-b")
	link(t, u, b, "p-b")
	link(t, u, a, "p-a")

	_, _, err := ListIdentities(t.Context(), u, u, db.ListOptions{})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	all, total, err := ListIdentities(t.Context(), admin, u, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	require.Len(t, all, 2)
	assert.Equal(t, "corp-a", all[0].Source)
	page, total, err := ListIdentities(t.Context(), admin, u, db.ListOptions{Page: 2, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	require.Len(t, page, 1)
	assert.Equal(t, "corp-b", page[0].Source)
	assert.False(t, page[0].Managed)
}

func TestSaveOrgSourceTopLevelOnly(t *testing.T) {
	prepare(t)
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	cfg := Cfg(newSAMLSource(t, "corp"))

	assert.ErrorIs(t, SaveOrgSource(t.Context(), outsider, org, cfg.SSOURL, cfg.CertificatePEM), util.ErrPermissionDenied)
	assert.ErrorContains(t, SaveOrgSource(t.Context(), owner, org, "ftp://x", cfg.CertificatePEM), "rule saml_sso_url")
	require.NoError(t, SaveOrgSource(t.Context(), owner, org, cfg.SSOURL, cfg.CertificatePEM))
	src, err := OrgSource(t.Context(), org.ID)
	require.NoError(t, err)
	require.NotNil(t, src)
	assert.Equal(t, org.ID, Cfg(src).OrgID)
	assert.NotEmpty(t, Cfg(src).SPKeyEncrypted)
	require.NoError(t, SaveOrgSource(t.Context(), owner, org, "https://other.example.com/sso", cfg.CertificatePEM))
	assert.Len(t, events(t, ActionGroupUpdate), 2)
	assert.Empty(t, LoginSources(t.Context())[1:], "only the instance source is listed")
}

func TestEnforcedSourcePrefersInstance(t *testing.T) {
	prepare(t)
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := EnforcedSource(t.Context(), org)
	assert.ErrorIs(t, err, util.ErrNotExist)

	cfg := &saml_source.Source{SSOURL: "https://org.example.com/sso", CertificatePEM: Cfg(newSAMLSource(t, "tmp")).CertificatePEM}
	tmp, err := SourceByName(t.Context(), "tmp")
	require.NoError(t, err)
	tmp.IsActive = false
	require.NoError(t, auth.UpdateSource(t.Context(), tmp))
	require.NoError(t, SaveOrgSource(t.Context(), owner, org, cfg.SSOURL, cfg.CertificatePEM))
	got, err := EnforcedSource(t.Context(), org)
	require.NoError(t, err)
	assert.Equal(t, "org-3", got.Name)

	inst := newSAMLSource(t, "corp")
	got, err = EnforcedSource(t.Context(), org)
	require.NoError(t, err)
	assert.Equal(t, inst.ID, got.ID)
}

func TestRequestCookieExpires(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	instance := slithub_setting.ScopeInstance()
	_, err := slithub_setting.Set(t.Context(), admin, instance, registry.KeySAMLRequestTTL, int64(60))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = slithub_setting.Set(t.Context(), admin, instance, registry.KeySAMLRequestTTL, int64(300))
	}) // A-88

	now := time.Now()
	v := requestCookieValue(7, "id-abc", now)
	assert.Equal(t, "id-abc", pendingRequestID(v, 7, now.Add(59*time.Second)))
	assert.Empty(t, pendingRequestID(v, 7, now.Add(61*time.Second)), "older than saml.request_ttl")
	assert.Empty(t, pendingRequestID(v, 8, now), "other source")
	assert.Empty(t, pendingRequestID(v+"0", 7, now), "bad MAC")
}

// orgSource saves the organisation SAML source of org 3 as its owner (user 2) and returns it.
func orgSource(t *testing.T) (*user_model.User, *user_model.User, *auth.Source) {
	t.Helper()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	cfg := Cfg(newSAMLSource(t, "corp"))
	require.NoError(t, SaveOrgSource(t.Context(), owner, org, cfg.SSOURL, cfg.CertificatePEM))
	src, err := OrgSource(t.Context(), org.ID)
	require.NoError(t, err)
	require.NotNil(t, src)
	return org, owner, src
}

func TestSaveOrgSourceKeepsDeactivation(t *testing.T) {
	t.Run("BR-IAM-03-002 #10 an organisation save keeps an administrator's deactivation", func(t *testing.T) {
		prepare(t)
		org, owner, src := orgSource(t)
		src.IsActive = false
		require.NoError(t, auth.UpdateSource(t.Context(), src))
		require.NoError(t, SaveOrgSource(t.Context(), owner, org, "https://again.example.com/sso", Cfg(src).CertificatePEM))
		got, err := OrgSource(t.Context(), org.ID)
		require.NoError(t, err)
		assert.False(t, got.IsActive, "the owner's save does not re-activate the source")
		assert.Equal(t, "https://again.example.com/sso", Cfg(got).SSOURL)
	})
}

func TestOrgSourceMatchesOrgID(t *testing.T) {
	t.Run("BR-IAM-03-002 #8 an organisation owner cannot take over an instance SAML source named org-<id>", func(t *testing.T) {
		prepare(t)
		org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		cfg := *Cfg(newSAMLSource(t, "corp"))
		cfg.OrgID = 0
		inst := &auth.Source{Type: auth.SAML, Name: "org-3", IsActive: true, Cfg: &cfg}
		require.NoError(t, auth.CreateSource(t.Context(), inst)) // a source named before X10b, through the model

		got, err := OrgSource(t.Context(), org.ID)
		require.NoError(t, err)
		assert.Nil(t, got)
		err = SaveOrgSource(t.Context(), owner, org, "https://owner.example.com/sso", cfg.CertificatePEM)
		require.ErrorIs(t, err, util.ErrInvalidArgument)
		assert.ErrorContains(t, err, "rule reserved")
		stored, err := auth.GetSourceByID(t.Context(), inst.ID)
		require.NoError(t, err)
		assert.Equal(t, cfg.SSOURL, Cfg(stored).SSOURL)
		assert.Equal(t, cfg.CertificatePEM, Cfg(stored).CertificatePEM)
		assert.Zero(t, Cfg(stored).OrgID)
	})
}

func TestUsableRefusesDeadOrgSource(t *testing.T) {
	t.Run("BR-IAM-03-002 #9 the ACS of an organisation source refuses after the organisation is soft-deleted and after it is purged", func(t *testing.T) {
		prepare(t)
		org, _, src := orgSource(t)
		assert.False(t, Usable(t.Context(), src), "instance source corp overrides")
		setCorp(t, false)
		assert.True(t, Usable(t.Context(), src), "live organisation")
		t.Cleanup(func() { grouptree.SetPending(nil) })
		grouptree.SetPending([]int64{org.ID})
		assert.False(t, Usable(t.Context(), src), "pending deletion")
		_, err := EnforcedSource(t.Context(), org)
		assert.ErrorIs(t, err, util.ErrNotExist, "the entry skips the source of a pending organisation")
		grouptree.SetPending(nil)
		assert.True(t, Usable(t.Context(), src), "restored")

		gone := *Cfg(src)
		gone.OrgID = 999999
		assert.False(t, Usable(t.Context(), &auth.Source{ID: src.ID, Type: auth.SAML, Name: "org-999999", IsActive: true, Cfg: &gone}), "unknown organisation")
		assert.True(t, Usable(t.Context(), newSAMLSource(t, "inst")), "an instance source")
	})
}

func TestSyncManagedLimitsInstanceOnly(t *testing.T) {
	t.Run("BR-IAM-03-003 #4 an organisation source's IdP does not set group creation or the project limit", func(t *testing.T) {
		prepare(t)
		_, _, src := orgSource(t)
		inst, err := SourceByName(t.Context(), "corp")
		require.NoError(t, err)
		attrs := map[string]any{"can_create_group": "true", "projects_limit": "7"}
		for _, c := range []struct {
			src   *auth.Source
			apply bool
		}{{src, false}, {inst, true}} {
			u := &user_model.User{Name: "saml-m-" + c.src.Name, Email: "saml-m-" + c.src.Name + "@example.com", LoginType: auth.SAML, LoginSource: c.src.ID, LoginName: "p-" + c.src.Name}
			require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
			before := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
			require.NoError(t, SyncManaged(t.Context(), c.src, before, attrs))
			got := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
			if c.apply {
				assert.True(t, got.AllowCreateOrganization, "instance source")
				assert.Equal(t, 7, got.MaxRepoCreation, "instance source")
			} else {
				assert.Equal(t, before.AllowCreateOrganization, got.AllowCreateOrganization, "organisation source")
				assert.Equal(t, before.MaxRepoCreation, got.MaxRepoCreation, "organisation source")
			}
		}
	})
}

func TestResolveRefusesDoerLinkForOrgSource(t *testing.T) {
	t.Run("BR-IAM-03-004 #6 a signed-in user is not linked through an organisation source", func(t *testing.T) {
		prepare(t)
		_, _, src := orgSource(t)
		ctx, resp := contexttest.MockContext(t, "/user/saml/org-3/acs")
		contexttest.LoadUser(t, ctx, 4)
		outcome, _, _, err := Resolve(ctx, src, &Identity{NameID: "p-org", Email: "x@example.com"})
		require.NoError(t, err)
		assert.Equal(t, OutcomeDone, outcome)
		assert.Equal(t, http.StatusSeeOther, resp.Code)
		assert.Equal(t, "/user/settings/security", resp.Header().Get("Location"))
		_, has, err := user_model.GetExternalLogin(t.Context(), src.ID, "p-org")
		require.NoError(t, err)
		assert.False(t, has, "no external_login_user row")
	})
}

func TestResolveKeepsForeignLink(t *testing.T) {
	t.Run("BR-IAM-03-004 #4 a SAML sign-in of an identity linked to another account leaves the link with that account", func(t *testing.T) {
		prepare(t)
		src := newSAMLSource(t, "corp")
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
		link(t, owner, src, "p-held")
		ctx, _ := contexttest.MockContext(t, "/user/saml/corp/acs")
		outcome, u, _, err := Resolve(ctx, src, &Identity{NameID: "p-held", Email: "x@example.com"})
		require.NoError(t, err)
		assert.Equal(t, OutcomeSignIn, outcome)
		assert.Equal(t, owner.ID, u.ID, "the sign-in is the linked account's")
		ctx, _ = contexttest.MockContext(t, "/user/saml/corp/acs")
		contexttest.LoadUser(t, ctx, 2)
		outcome, _, _, err = Resolve(ctx, src, &Identity{NameID: "p-held", Email: "x@example.com"})
		require.NoError(t, err)
		assert.Equal(t, OutcomeDone, outcome)
		l, has, err := user_model.GetExternalLogin(t.Context(), src.ID, "p-held")
		require.NoError(t, err)
		require.True(t, has)
		assert.Equal(t, owner.ID, l.UserID)
	})
}

func TestResolveAutoRegisterOffPromptsLink(t *testing.T) {
	t.Run("BR-IAM-03-004 #5 a SAML identity without account and with auto-registration off is prompted to link", func(t *testing.T) {
		prepare(t)
		t.Cleanup(test.MockVariableValue(&setting.OAuth2Client.EnableAutoRegistration, true))
		src := newSAMLSource(t, "corp")
		ctx, _ := contexttest.MockContext(t, "/user/saml/corp/acs")
		outcome, _, g, err := Resolve(ctx, src, &Identity{NameID: "p-none", Email: "none@example.com", Username: "none"})
		require.NoError(t, err)
		assert.Equal(t, OutcomeLink, outcome)
		assert.True(t, slithub_directory.AutoRegisterRefused(g.RawData), "the link session carries the refusal mark")
	})
}

// The signed replay is covered by the acceptance test BR-IAM-03-002 #15.
func TestHandleResponseConsumesRequest(t *testing.T) {
	t.Run("BR-IAM-03-002 #11 a replayed SAMLResponse is refused", func(t *testing.T) {
		prepare(t)
		src := newSAMLSource(t, "corp")
		sp, err := Cfg(src).ServiceProvider(setting.AppURL)
		require.NoError(t, err)
		acs := sp.AcsURL.String()
		raw := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="` + acs + `">` +
			`<saml:Assertion><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData Recipient="` + acs + `"/></saml:SubjectConfirmation></saml:Subject>` +
			`<saml:Conditions><saml:AudienceRestriction><saml:Audience>` + sp.EntityID + `</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>`
		require.Empty(t, saml_source.CheckResponse([]byte(raw), acs, sp.EntityID, false), "the response passes the pre-checks")
		post := func(cookie string) (string, *http.Response) {
			ctx, resp := contexttest.MockContext(t, "POST /user/saml/corp/acs")
			contexttest.MockRequestPostForm(ctx.Req, url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(raw))}})
			if cookie != "" {
				ctx.Req.Header.Set("Cookie", cookieName+"="+cookie)
			}
			id, check, err := HandleResponse(ctx, src)
			require.NoError(t, err)
			assert.Nil(t, id)
			return check, resp.Result()
		}
		_, first := post(requestCookieValue(src.ID, "id-1", time.Now()))
		expired := false
		for _, c := range first.Cookies() {
			expired = expired || (c.Name == cookieName && c.MaxAge < 0)
		}
		assert.True(t, expired, "the first post expires the request cookie")
		check, _ := post("")
		assert.Equal(t, saml_source.CheckValidation, check, "a post without a pending request is refused")
	})
}

// TestSAMLGroupsNeedValidAssertion (contract S32 6(b), X16b item 8): a response with a groups attribute and an empty
// signature passes the pre-checks with a pending request but is refused by HandleResponse, so no directory-group
// membership is written (the route calls dirgroup.SyncSAML only after a valid identity).
func TestSAMLGroupsNeedValidAssertion(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	sp, err := Cfg(src).ServiceProvider(setting.AppURL)
	require.NoError(t, err)
	acs := sp.AcsURL.String()
	raw := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="` + acs + `">` +
		`<saml:Assertion><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData Recipient="` + acs + `"/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions><saml:AudienceRestriction><saml:Audience>` + sp.EntityID + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`
	require.Empty(t, saml_source.CheckResponse([]byte(raw), acs, sp.EntityID, false), "the response passes the pre-checks")
	ctx, _ := contexttest.MockContext(t, "POST /user/saml/corp/acs")
	contexttest.MockRequestPostForm(ctx.Req, url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(raw))}})
	ctx.Req.Header.Set("Cookie", cookieName+"="+requestCookieValue(src.ID, "id-1", time.Now()))
	id, check, err := HandleResponse(ctx, src)
	require.NoError(t, err)
	assert.Nil(t, id, "an unsigned assertion gives no identity")
	assert.Equal(t, saml_source.CheckValidation, check)
	n, err := db.GetEngine(t.Context()).Count(new(slithub_role_model.DirMember))
	require.NoError(t, err)
	assert.Zero(t, n, "no directory-group membership is written")
}

// setCorp switches the instance SAML source "corp" of orgSource.
func setCorp(t *testing.T, active bool) *auth.Source {
	t.Helper()
	src := new(auth.Source)
	has, err := db.GetEngine(t.Context()).Where("name = ?", "corp").Get(src)
	require.NoError(t, err)
	require.True(t, has)
	src.IsActive = active
	require.NoError(t, auth.UpdateSource(t.Context(), src))
	return src
}

func setActive(t *testing.T, id int64, active bool) {
	t.Helper()
	_, err := db.GetEngine(t.Context()).ID(id).Cols("is_active").Update(&auth.Source{IsActive: active})
	require.NoError(t, err)
}

// oauthSource makes an OAuth2 source; active is set by a column update, which skips the registration's network call.
func oauthSource(t *testing.T, name, provider string) *auth.Source {
	t.Helper()
	src := &auth.Source{Type: auth.OAuth2, Name: name, Cfg: &oauth2.Source{Provider: provider, ClientID: "x", OpenIDConnectAutoDiscoveryURL: "http://127.0.0.1:1/.well-known/openid-configuration"}}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	setActive(t, src.ID, true)
	got, err := auth.GetSourceByID(t.Context(), src.ID)
	require.NoError(t, err)
	require.True(t, got.IsActive)
	require.Equal(t, provider, got.Cfg.(*oauth2.Source).Provider)
	return got
}

func signinSwitch(t *testing.T, id int64, on bool) {
	t.Helper()
	require.NoError(t, slithub_directory_model.SaveOptions(t.Context(), &slithub_directory_model.SourceOptions{SourceID: id, SigninEnabled: on}))
}

func TestOrgSourceOverride(t *testing.T) {
	prepare(t)
	_, _, src := orgSource(t)
	check := func(want bool, msg string) {
		t.Helper()
		assert.Equal(t, want, Overridden(t.Context(), src), msg)
		assert.Equal(t, !want, Usable(t.Context(), src), msg)
	}
	corp := setCorp(t, false)
	check(false, "no instance source")
	corp = setCorp(t, true)
	check(true, "instance SAML")
	assert.True(t, Usable(t.Context(), corp), "the instance source itself")
	signinSwitch(t, corp.ID, false)
	check(false, "instance SAML with sign-in off")
	signinSwitch(t, corp.ID, true)
	setCorp(t, false)

	oidc := oauthSource(t, "x18c-oidc", "openidConnect")
	check(true, "instance OIDC")
	signinSwitch(t, oidc.ID, false)
	check(false, "instance OIDC with sign-in off")
	setActive(t, oidc.ID, false)
	oauthSource(t, "x18c-github", "github")
	check(false, "a non-OIDC OAuth2 source")
}

func TestEnforcedSourceOverride(t *testing.T) {
	prepare(t)
	org, _, src := orgSource(t)
	enforced := func(want int64, msg string) {
		t.Helper()
		got, err := EnforcedSource(t.Context(), org)
		require.NoError(t, err, msg)
		assert.Equal(t, want, got.ID, msg)
	}
	corp := setCorp(t, false)
	enforced(src.ID, "organisation source only")
	oidc := oauthSource(t, "x18c-oidc", "openidConnect")
	enforced(oidc.ID, "instance OIDC")
	oauthSource(t, "x18c-oidc2", "openidConnect")
	enforced(oidc.ID, "two OIDC sources give the lower ID")
	setCorp(t, true)
	enforced(corp.ID, "SAML wins over OIDC")
	second := newSAMLSource(t, "corp2")
	require.Greater(t, second.ID, corp.ID)
	enforced(corp.ID, "two SAML sources give the lower ID")
}

func TestLinkRefused(t *testing.T) {
	prepare(t)
	org, _, src := orgSource(t)
	corp := setCorp(t, false)
	assert.False(t, LinkRefused(t.Context(), src.ID), "no instance source")
	setCorp(t, true)
	assert.True(t, LinkRefused(t.Context(), src.ID), "overridden")
	assert.False(t, LinkRefused(t.Context(), corp.ID), "the instance source, active")
	setCorp(t, false)
	assert.False(t, LinkRefused(t.Context(), corp.ID), "the instance source, inactive")
	assert.False(t, LinkRefused(t.Context(), oauthSource(t, "x18c-github", "github").ID), "an OAuth2 source")
	assert.True(t, LinkRefused(t.Context(), 999999), "unknown source")
	t.Cleanup(func() { grouptree.SetPending(nil) })
	grouptree.SetPending([]int64{org.ID})
	assert.True(t, LinkRefused(t.Context(), src.ID), "organisation pending deletion")
}

// X21a finding 5: a new provider address or certificate drops the links of accounts that only linked to the source.
func TestSaveOrgSourceNewProviderDropsLinks(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	cfg := Cfg(newSAMLSource(t, "corp"))
	require.NoError(t, SaveOrgSource(ctx, owner, org, cfg.SSOURL, cfg.CertificatePEM))
	src, err := OrgSource(ctx, org.ID)
	require.NoError(t, err)
	linked := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	own := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	_, err = db.GetEngine(ctx).ID(own.ID).Cols("login_source").Update(&user_model.User{LoginSource: src.ID})
	require.NoError(t, err)
	link(t, linked, src, "nid-4")
	link(t, own, src, "nid-5")
	has := func(u *user_model.User) bool {
		ok, err := db.GetEngine(ctx).Where("user_id = ? AND login_source_id = ?", u.ID, src.ID).Exist(new(user_model.ExternalLoginUser))
		require.NoError(t, err)
		return ok
	}

	require.NoError(t, SaveOrgSource(ctx, owner, org, cfg.SSOURL, cfg.CertificatePEM))
	assert.True(t, has(linked), "an unchanged save keeps the links")
	require.NoError(t, SaveOrgSource(ctx, owner, org, "https://other.example.com/sso", cfg.CertificatePEM))
	assert.False(t, has(linked), "new SSO URL")
	assert.True(t, has(own), "an account of this source keeps its link")

	link(t, linked, src, "nid-4")
	other := Cfg(newSAMLSource(t, "corp2"))
	require.NoError(t, SaveOrgSource(ctx, owner, org, "https://other.example.com/sso", other.CertificatePEM))
	assert.False(t, has(linked), "new certificate")
	assert.True(t, has(own))
}

// TestSyncManagedRevokedGPGKey: the SAML upload path records a revocation as the other two do (BR-REPO-06-027).
func TestSyncManagedRevokedGPGKey(t *testing.T) {
	prepare(t)
	src := newSAMLSource(t, "corp")
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}
	e, err := openpgp.NewEntity("k", "", "saml-rev@example.com", cfg)
	require.NoError(t, err)
	require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, e.Serialize(w))
	require.NoError(t, w.Close())
	u := &user_model.User{Name: "saml-rev", Email: "saml-rev@example.com", LoginType: auth.SAML, LoginSource: src.ID, LoginName: "p-rev"}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	p := e.PrimaryKey.KeyIdString()
	for range 2 {
		require.NoError(t, SyncManaged(t.Context(), src, u, map[string]any{"gpg_keys": buf.String()}))
		ok, err := gpgkeystate.IsRevoked(t.Context(), p, p)
		require.NoError(t, err)
		assert.True(t, ok)
		es := events(t, slithub_gpgkey.ActionRevoke)
		require.Len(t, es, 1)
		assert.Equal(t, user_model.NewAuthSourceUser().ID, es[0].ActorID)
	}
}
