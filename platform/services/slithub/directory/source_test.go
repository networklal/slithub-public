// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/util"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/auth/source/oauth2"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/auth/source/smtp"
	"gitea.dev/services/slithub/directory"

	"gitea.dev/services/auth/source/pam"
	"gitea.dev/services/auth/source/sspi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"reflect"
)

func TestCheckSourceName(t *testing.T) {
	prepare(t)
	refused := []*auth.Source{
		{Type: auth.LDAP, Name: "org-5", Cfg: &ldap.Source{}},
		{Type: auth.SAML, Name: "ORG-12", Cfg: &saml_source.Source{}},
		{Type: auth.SAML, Name: "org-5", Cfg: &saml_source.Source{OrgID: 6}},
	}
	for _, s := range refused {
		err := directory.CheckSourceName(s)
		require.ErrorIs(t, err, util.ErrInvalidArgument, s.Name)
		assert.ErrorContains(t, err, "rule reserved")
	}
	accepted := []*auth.Source{
		{Type: auth.LDAP, Name: "org-x", Cfg: &ldap.Source{}},
		{Type: auth.LDAP, Name: "myorg-5", Cfg: &ldap.Source{}},
		{Type: auth.SAML, Name: "org-5", Cfg: &saml_source.Source{OrgID: 5}},
	}
	for _, s := range accepted {
		assert.NoError(t, directory.CheckSourceName(s), s.Name)
	}
	err := auth_service.CreateSource(t.Context(), &auth.Source{Type: auth.LDAP, Name: "org-5", IsActive: true, Cfg: &ldap.Source{Name: "org-5"}})
	require.ErrorIs(t, err, util.ErrInvalidArgument, "the service funnel refuses it")
	n, err := db.GetEngine(t.Context()).Where("name = ?", "org-5").Count(new(auth.Source))
	require.NoError(t, err)
	assert.Zero(t, n, "nothing written")
}

func TestRecordSourceChange(t *testing.T) {
	t.Run("BR-ADMIN-01-016 #6 a change of an authentication source is recorded with non-secret before and after values", func(t *testing.T) {
		prepare(t)
		ctx := t.Context()
		// secret-scan:fixture test-only value
		src := &auth.Source{Type: auth.LDAP, Name: "x10b-ldap", IsActive: true, Cfg: &ldap.Source{Name: "x10b-ldap", Host: "ldap-a", Port: 389, BindDN: "cn=a", BindPassword: "pw-one-x10b"}}
		require.NoError(t, auth_service.CreateSource(ctx, src))
		es := events(t, directory.ActionAuthSourceUpdate)
		require.Len(t, es, 1, "create")
		assert.Nil(t, meta(es[0])["before"])
		assert.Equal(t, "set", meta(es[0])["after"].(map[string]any)["bind_password"])
		assert.Equal(t, "x10b-ldap", meta(es[0])["auth_source"])

		save := func(edit func(*ldap.Source)) {
			s, err := auth.GetSourceByID(ctx, src.ID)
			require.NoError(t, err)
			edit(s.Cfg.(*ldap.Source))
			require.NoError(t, auth_service.UpdateSource(ctx, s))
		}
		save(func(c *ldap.Source) { c.Host = "ldap-b" })
		es = events(t, directory.ActionAuthSourceUpdate)
		require.Len(t, es, 2)
		assert.Equal(t, "ldap-a", meta(es[1])["before"].(map[string]any)["host"])
		assert.Equal(t, "ldap-b", meta(es[1])["after"].(map[string]any)["host"])
		assert.Equal(t, "unchanged", meta(es[1])["after"].(map[string]any)["bind_password"])

		// secret-scan:fixture test-only value
		save(func(c *ldap.Source) { c.BindPassword = "pw-two-x10b" })
		es = events(t, directory.ActionAuthSourceUpdate)
		require.Len(t, es, 3)
		assert.Equal(t, "changed", meta(es[2])["after"].(map[string]any)["bind_password"])
		for _, e := range es {
			assert.NotContains(t, e.Metadata, "pw-one-x10b")
			assert.NotContains(t, e.Metadata, "pw-two-x10b")
			assert.NotContains(t, e.Metadata, "cn=a")
		}

		save(func(*ldap.Source) {})
		assert.Len(t, events(t, directory.ActionAuthSourceUpdate), 3, "an unchanged save records nothing")

		s, err := auth.GetSourceByID(ctx, src.ID)
		require.NoError(t, err)
		require.NoError(t, auth_service.DeleteSource(ctx, s))
		es = events(t, directory.ActionAuthSourceUpdate)
		require.Len(t, es, 4, "delete")
		assert.Nil(t, meta(es[3])["after"])
		assert.Equal(t, "x10b-ldap", meta(es[3])["before"].(map[string]any)["name"])
	})
	t.Run("every allow-listed key exists in the marshalled sample of its source type", func(t *testing.T) {
		keys := map[string]bool{}
		secrets := map[string]bool{}
		for _, cfg := range []auth.Config{
			// secret-scan:fixture test-only value
			&ldap.Source{BindDN: "x", BindPassword: "y"},
			&oauth2.Source{ClientSecret: "z"},
			&saml_source.Source{CertificatePEM: "c", IdPMetadataXML: "m"},
			&smtp.Source{},
		} {
			st := directory.SnapshotOf(&auth.Source{Type: auth.LDAP, Name: "s", Cfg: cfg})
			for k := range st.Fields {
				keys[k] = true
			}
			for k := range st.Secrets {
				secrets[k] = true
			}
		}
		for _, k := range strings.Fields("host port security_protocol skip_verify user_base user_dn filter admin_filter restricted_filter " +
			"groups_enabled group_dn group_filter provider client_id openid_connect_auto_discovery_url scopes admin_group restricted_group " +
			"idp_entity_id sso_url require_encrypted_assertions org_id auth allowed_domains force_smtps name type is_active is_sync_enabled two_factor_policy") {
			assert.True(t, keys[k], k)
		}
		for _, k := range strings.Fields("bind_dn bind_password client_secret certificate_pem idp_metadata_xml") {
			assert.True(t, secrets[k], k)
		}
	})
}

func TestSetSourceOptionsSkipsUnchanged(t *testing.T) {
	t.Run("BR-IAM-02-033 #5 an unchanged save records no source_signin_update", func(t *testing.T) {
		prepare(t)
		ctx := t.Context()
		src := newSource(t, auth.LDAP, "x10b-opts", &ldap.Source{Name: "x10b-opts"})
		cli := directory.SetSourceOptions
		require.NoError(t, cli(ctx, adminUser(t), src.ID, optionalBool(true), optionalNone()))
		assert.Empty(t, events(t, directory.ActionSourceSigninUpdate), "the defaults saved again")
		require.NoError(t, cli(ctx, adminUser(t), src.ID, optionalBool(false), optionalNone()))
		assert.Len(t, events(t, directory.ActionSourceSigninUpdate), 1)
		require.NoError(t, cli(ctx, adminUser(t), src.ID, optionalBool(false), optionalBool(false)))
		assert.Len(t, events(t, directory.ActionSourceSigninUpdate), 1, "unchanged")
	})
}

func adminUser(t *testing.T) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
}

func optionalBool(v bool) optional.Option[bool] { return optional.Some(v) }

func optionalNone() optional.Option[bool] { return optional.None[bool]() }

func TestSourceStateComplete(t *testing.T) {
	// every exported field of the upstream config structs is a plain field or a secret, never lost
	for _, cfg := range []auth.Config{&ldap.Source{}, &oauth2.Source{}, &saml_source.Source{}, &smtp.Source{}, &pam.Source{}, &sspi.Source{}} {
		typ := reflect.TypeOf(cfg).Elem()
		for i := range typ.NumField() {
			f := typ.Field(i)
			if f.Anonymous || !f.IsExported() {
				continue
			}
			v := reflect.New(typ)
			switch f.Type.Kind() {
			case reflect.Bool:
				v.Elem().Field(i).SetBool(true)
			case reflect.String:
				v.Elem().Field(i).SetString("made-up-x27")
			case reflect.Slice:
				v.Elem().Field(i).Set(reflect.Append(v.Elem().Field(i), reflect.Zero(f.Type.Elem())))
			case reflect.Pointer:
				v.Elem().Field(i).Set(reflect.New(f.Type.Elem()))
			default:
				v.Elem().Field(i).Set(reflect.ValueOf(7).Convert(f.Type))
			}
			snap := func(c any) *directory.SourceState {
				return directory.SnapshotOf(&auth.Source{Type: auth.LDAP, Name: "s", Cfg: c.(auth.Config)})
			}
			changed := !reflect.DeepEqual(snap(reflect.New(typ).Interface()), snap(v.Interface()))
			assert.Equal(t, !strings.HasSuffix(f.Name, "Encrypt"), changed, "%s.%s", typ, f.Name)
		}
	}
	st := directory.SnapshotOf(&auth.Source{Type: auth.LDAP, Name: "source-name", Cfg: &ldap.Source{Name: "config-name"}})
	assert.Equal(t, "source-name", st.Fields["name"])
	assert.Equal(t, "config-name", st.Fields["config_name"])
}

type unknownConfigX27 struct {
	saml_source.Source
	ExtraList []string
}

// X27 section 5: a config key that is not listed reads set or changed, never its value.
func TestSourceStateUnlistedKeys(t *testing.T) {
	// secret-scan:fixture test-only values
	key, item := "made-up-"+"x27-key", "made-up-"+"x27-item"
	st := directory.SnapshotOf(&auth.Source{Type: auth.SAML, Name: "s", Cfg: &unknownConfigX27{
		Source: saml_source.Source{SPKeyEncrypted: key}, ExtraList: []string{item},
	}})
	// SPKeyEncrypted ends in Encrypted, not Encrypt: it has no clear twin and is compared as a secret
	assert.Contains(t, st.Secrets, "SPKeyEncrypted")
	assert.Contains(t, st.Secrets, "ExtraList")
	fields, err := json.Marshal(st.Fields)
	require.NoError(t, err)
	assert.NotContains(t, string(fields), key)
	assert.NotContains(t, string(fields), item)
}
