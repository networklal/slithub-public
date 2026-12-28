// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-ADMIN-01-023

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/keyusage"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	slithub_sshauth "gitea.dev/services/slithub/sshauth"

	"github.com/42wim/httpsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func x20aSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

func x20aSigned(t *testing.T, s ssh.Signer, cert *ssh.Certificate) (int64, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
	if cert != nil {
		req.Header.Set("X-Ssh-Certificate", base64.RawStdEncoding.EncodeToString(cert.Marshal()))
	}
	signer, _, err := httpsig.NewSSHSigner(s, httpsig.DigestSha512, []string{httpsig.RequestTarget, "(created)", "(expires)"}, httpsig.Signature, 60)
	require.NoError(t, err)
	require.NoError(t, signer.SignRequest(ssh.FingerprintSHA256(s.PublicKey()), req, nil))
	u, err := (&HTTPSign{}).Verify(req, httptest.NewRecorder(), nil, nil)
	if u == nil {
		return 0, err
	}
	return u.ID, err
}

// The public Vagrant key, on the compromised list.
const x20aVagrantKey = "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEA6NF8iallvQVp22WDkTkyrtvp9eWW6A8YVr+kz4TjGYe7gHzIw+niNltGEFHzD8+v1I2YJ6oXevct1YeS0o9HZyN1Q9qgCgzUFtdOKLv6IedplqoPkcmF0aYet2PkEDo3MlTBckFXPITAMzF8dJSIFo9D8HfdOV0IAdx4O7PtixWKn5y2hMNG0zQPyUecp4pzC6kivAIhyfHilFR61RGL+GPXQ2MWZWFYbAGjyiYJnAmCP3NOTd0jMZEnDkbUvxhMmBYSdETk1rRgm+R4LOzFUGaHqHDLKLX+FIPKcF96hrucXzcWyLbIbEgE98OHlnVYCzRdK8jlqm8tehUc9c9WhQ== vagrant insecure public key"

// TestHTTPSignAppliesKeyRules (contract X20a finding 2): a signed request obeys the key rules of Git over SSH.
func TestHTTPSignAppliesKeyRules(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	s := x20aSigner(t)
	key, err := asymkey_model.AddPublicKey(ctx, 2, "x20a", string(ssh.MarshalAuthorizedKey(s.PublicKey())), 0, false)
	require.NoError(t, err)

	allowed := func(t *testing.T) {
		t.Helper()
		id, err := x20aSigned(t, s, nil)
		require.NoError(t, err)
		require.EqualValues(t, 2, id)
	}
	refused := func(t *testing.T) {
		t.Helper()
		id, err := x20aSigned(t, s, nil)
		assert.Zero(t, id)
		assert.EqualError(t, err, "this SSH key may not be used to sign in")
	}
	allowed(t)

	t.Run("BR-IAM-05-022 compromised", func(t *testing.T) {
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		assert.True(t, slithub_sshauth.Refused(ctx, &asymkey_model.PublicKey{ID: 99, OwnerID: 2, Type: asymkey_model.KeyTypeUser, Content: x20aVagrantKey}, u))
		assert.False(t, slithub_sshauth.Refused(ctx, key, u), "control")
	})
	t.Run("BR-ADMIN-01-023 past its expiry", func(t *testing.T) {
		row := &slithub_credential_model.KeyExpiry{KeyID: key.ID, ExpiresUnix: timeutil.TimeStampNow() - 1}
		require.NoError(t, db.Insert(ctx, row))
		refused(t)
		_, err := db.GetEngine(ctx).Where("key_id = ?", key.ID).Delete(new(slithub_credential_model.KeyExpiry))
		require.NoError(t, err)
		allowed(t)
	})
	t.Run("BR-ADMIN-01-023 older than the lifetime", func(t *testing.T) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySSHKeyMaxLifetimeDays, Value: int64(30)}})
		defer registry.Replace(nil)
		allowed(t)
		setCreated := func(at time.Time) {
			_, err := db.GetEngine(ctx).Exec("UPDATE public_key SET created_unix = ? WHERE id = ?", at.Unix(), key.ID)
			require.NoError(t, err)
		}
		setCreated(time.Now().Add(-31 * 24 * time.Hour))
		defer setCreated(time.Now())
		refused(t)
	})
	t.Run("BR-IAM-05-022 below the minimum length", func(t *testing.T) {
		defer test.MockVariableValue(&setting.SSH.MinimumKeySizeCheck, true)()
		defer test.MockVariableValue(&setting.SSH.MinimumKeySizes, map[string]int{"ed25519": 512})()
		refused(t)
	})
	t.Run("BR-IAM-05-022 signing only", func(t *testing.T) {
		require.NoError(t, keyusage.Set(ctx, key.ID, keyusage.UsageSigning))
		refused(t)
		_, err := db.GetEngine(ctx).Where("key_id = ?", key.ID).Delete(new(keyusage.KeyUsage))
		require.NoError(t, err)
		allowed(t)
	})
	t.Run("a failed lookup refuses", func(t *testing.T) {
		_, err := db.GetEngine(ctx).Exec("ALTER TABLE slithub_key_expiry RENAME TO x20a_hidden")
		require.NoError(t, err)
		defer func() {
			_, err := db.GetEngine(ctx).Exec("ALTER TABLE x20a_hidden RENAME TO slithub_key_expiry")
			require.NoError(t, err)
		}()
		refused(t)
	})
	t.Run("BR-IAM-03-020 idp_only.ssh_keys, also for a certificate principal", func(t *testing.T) {
		ca, holder := x20aSigner(t), x20aSigner(t)
		defer test.MockVariableValue(&setting.SSH.TrustedUserCAKeys, []string{string(ssh.MarshalAuthorizedKey(ca.PublicKey()))})()
		defer test.MockVariableValue(&setting.SSH.TrustedUserCAKeysParsed, []ssh.PublicKey{ca.PublicKey()})()
		require.NoError(t, db.Insert(ctx, &asymkey_model.PublicKey{OwnerID: 2, Name: "x20a-principal", Content: "x20a-principal", Type: asymkey_model.KeyTypePrincipal}))
		cert := &ssh.Certificate{Key: holder.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"x20a-principal"}, ValidBefore: ssh.CertTimeInfinity}
		require.NoError(t, cert.SignCert(rand.Reader, ca))
		id, err := x20aSigned(t, holder, cert)
		require.NoError(t, err)
		require.EqualValues(t, 2, id)

		require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 2, ExternalID: "x20a", UserName: "user2"}))
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyIdPOnlySSHKeys, Value: true}})
		defer registry.Replace(nil)
		refused(t)
		id, err = x20aSigned(t, holder, cert)
		assert.Zero(t, id)
		assert.Error(t, err)
	})
}
