// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sigstate_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/gpgkeystate"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/sigdetail"
	"gitea.dev/modules/test"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/slithub/sigstate"
	"gitea.dev/services/slithub/x509sig"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var cfg = &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}

// user2 and user4 of the fixtures, with their activated e-mails
const (
	mail2 = "user2@example.com"
	mail4 = "user4@example.com"
)

func newKey(t *testing.T, emails ...string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("k", "", emails[0], cfg)
	require.NoError(t, err)
	for _, m := range emails[1:] {
		require.NoError(t, e.AddUserId("k", "", m, cfg))
	}
	require.NoError(t, e.AddSigningSubkey(cfg))
	return e
}

func armored(t *testing.T, list ...*openpgp.Entity) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	for _, e := range list {
		require.NoError(t, e.Serialize(w))
	}
	require.NoError(t, w.Close())
	return buf.String()
}

func register(t *testing.T, uid int64, list ...*openpgp.Entity) {
	t.Helper()
	_, err := asymkey_model.AddGPGKey(t.Context(), uid, armored(t, list...), "", "")
	require.NoError(t, err)
}

const oid = "0123456789012345678901234567890123456789"

// commit builds a signed commit; form changes the gpgsig value, keyID selects the signing key (0: the signing subkey).
func commit(t *testing.T, e *openpgp.Entity, email, id string, form func(string) string, keyID uint64) *git.Commit {
	t.Helper()
	sig := "x <" + email + "> 1700000000 +0000"
	head := "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor " + sig + "\ncommitter " + sig + "\n"
	body := "\nm " + id + "\n"
	var buf bytes.Buffer
	require.NoError(t, openpgp.ArmoredDetachSign(&buf, e, strings.NewReader(head+body), &packet.Config{Algorithm: cfg.Algorithm, SigningKeyId: keyID}))
	value := buf.String()
	if form != nil {
		value = form(value)
	}
	c, err := git.CommitFromReader(git.MustIDFromString(id), strings.NewReader(head+"gpgsig "+strings.ReplaceAll(value, "\n", "\n ")+"\n"+body))
	require.NoError(t, err)
	require.NotNil(t, c.Signature)
	return c
}

func verify(t *testing.T, c *git.Commit) *asymkey_model.CommitVerification {
	t.Helper()
	return asymkey_service.ParseCommitWithSignature(t.Context(), c)
}

func records(t *testing.T) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Count(new(gpgkeystate.VerifiedObject))
	require.NoError(t, err)
	return n
}

func prepare(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(gpgkeystate.VerifiedObject), new(gpgkeystate.Revocation), new(asymkey_model.GPGKey), new(asymkey_model.GPGKeyImport)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
}

func revoke(t *testing.T, primary, keyID string) {
	t.Helper()
	_, err := gpgkeystate.Revoke(t.Context(), 2, primary, []string{keyID})
	require.NoError(t, err)
}

func assertRefused(t *testing.T, v *asymkey_model.CommitVerification, reason string) {
	t.Helper()
	assert.False(t, v.Verified)
	assert.False(t, v.Warning)
	assert.Equal(t, reason, v.Reason)
	assert.NotNil(t, v.CommittingUser)
}

func TestUpstreamPath(t *testing.T) {
	forms := map[string]func(string) string{
		"plain":         nil,
		"leading text":  func(s string) string { return "a line\n" + s },
		"leading space": func(s string) string { return " " + s },
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			prepare(t)
			e := newKey(t, mail2)
			register(t, 2, e)
			good := verify(t, commit(t, e, mail2, oid, form, 0))
			if name == "plain" {
				require.True(t, good.Verified, good.Reason) // control
			}
			foreign := verify(t, commit(t, e, "foreign@example.org", oid, form, 0))
			assert.False(t, foreign.Verified)
			p := e.PrimaryKey.KeyIdString()
			revoke(t, p, p)
			revoked := verify(t, commit(t, e, mail2, oid, form, 0))
			assert.False(t, revoked.Verified)
			if good.Verified {
				assert.Equal(t, "slithub.gpg.email_not_identity", foreign.Reason)
				assert.Equal(t, "slithub.gpg.key_revoked", revoked.Reason)
			}
		})
	}
}

func TestVerifyOrder(t *testing.T) {
	t.Run("record, details and removal", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		c := commit(t, e, mail2, oid, nil, 0)
		v := verify(t, c)
		require.True(t, v.Verified, v.Reason)
		require.NotNil(t, v.SlithubDetails)
		assert.Equal(t, "GPG", v.SlithubDetails.Type)
		assert.Len(t, v.SlithubDetails.Fingerprint, 40)
		assert.Equal(t, "user2", v.SlithubDetails.Signer)
		verify(t, c)
		assert.EqualValues(t, 1, records(t))

		key := unittest.AssertExistsAndLoadBean(t, &asymkey_model.GPGKey{KeyID: e.PrimaryKey.KeyIdString()})
		require.NoError(t, asymkey_model.DeleteGPGKey(t.Context(), &user_model.User{ID: 2}, key.ID))
		after := verify(t, c)
		require.True(t, after.Verified, after.Reason)
		assert.Equal(t, v.SlithubDetails.Fingerprint, after.SlithubDetails.Fingerprint)
		// an object that was never verified has no record
		other := verify(t, commit(t, e, mail2, strings.Repeat("a", 40), nil, 0))
		assert.False(t, other.Verified)
		assert.Equal(t, asymkey_model.NoKeyFound, other.Reason)
		assert.Equal(t, "", other.SlithubDetails.Signer)
		assert.Len(t, other.SlithubDetails.Fingerprint, 40)
		// a revocation beats the record
		p := e.PrimaryKey.KeyIdString()
		revoke(t, p, p)
		assertRefused(t, verify(t, c), "slithub.gpg.key_revoked")
	})

	t.Run("revocation read fails closed", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		defer test.MockVariableValue(sigstate.IsRevoked, func(context.Context, string, string) (bool, error) { return false, errors.New("boom") })()
		assertRefused(t, verify(t, commit(t, e, mail2, oid, nil, 0)), "gpg.error.failed_retrieval_gpg_keys")
	})

	t.Run("e-mail rule", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2, "later@example.com")
		register(t, 2, e)
		c := commit(t, e, "later@example.com", oid, nil, 0)
		assertRefused(t, verify(t, c), "slithub.gpg.email_not_identity")
		require.NoError(t, db.Insert(t.Context(), &user_model.EmailAddress{UID: 2, Email: "later@example.com", LowerEmail: "later@example.com", IsActivated: true}))
		assert.True(t, verify(t, c).Verified, "activated after the upload")
		placeholder := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).GetPlaceholderEmail()
		assert.False(t, verify(t, commit(t, e, placeholder, oid, nil, 0)).Verified)
	})

	t.Run("a revoked user ID is refused", func(t *testing.T) {
		prepare(t)
		const gone = "gone@example.com"
		e := newKey(t, mail2, gone)
		require.NoError(t, db.Insert(t.Context(), &user_model.EmailAddress{UID: 2, Email: gone, LowerEmail: gone, IsActivated: true}))
		for _, ident := range e.Identities {
			if ident.UserId.Email != gone {
				continue
			}
			sig := &packet.Signature{Version: e.PrimaryKey.Version, SigType: packet.SigTypeCertificationRevocation, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA256, CreationTime: time.Now(), IssuerKeyId: &e.PrimaryKey.KeyId}
			require.NoError(t, sig.SignUserId(ident.UserId.Id, e.PrimaryKey, e.PrivateKey, cfg))
			ident.Revocations = append(ident.Revocations, sig)
			ident.Signatures = append(ident.Signatures, sig)
		}
		register(t, 2, e)
		assert.True(t, verify(t, commit(t, e, mail2, oid, nil, 0)).Verified, "control")
		assertRefused(t, verify(t, commit(t, e, gone, oid, nil, 0)), "slithub.gpg.email_not_identity")
	})

	t.Run("a second key of one upload is judged by its own user IDs", func(t *testing.T) {
		prepare(t)
		a, b := newKey(t, mail2), newKey(t, "user2-b@example.com")
		require.NoError(t, db.Insert(t.Context(), &user_model.EmailAddress{UID: 2, Email: "user2-b@example.com", LowerEmail: "user2-b@example.com", IsActivated: true}))
		register(t, 2, a, b)
		assert.True(t, verify(t, commit(t, b, "user2-b@example.com", oid, nil, 0)).Verified)
		assertRefused(t, verify(t, commit(t, b, mail2, oid, nil, 0)), "slithub.gpg.email_not_identity")
	})

	t.Run("no import row, and a revocation in the import text", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		p := e.PrimaryKey.KeyIdString()
		c := commit(t, e, mail2, oid, nil, 0)
		_, err := db.GetEngine(t.Context()).Where("key_id = ?", p).Delete(new(asymkey_model.GPGKeyImport))
		require.NoError(t, err)
		assert.True(t, verify(t, c).Verified, "the e-mails of the key row")
		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		require.NoError(t, db.Insert(t.Context(), &asymkey_model.GPGKeyImport{KeyID: p, Content: armored(t, e)}))
		assertRefused(t, verify(t, c), "slithub.gpg.key_revoked")
	})

	t.Run("pairs", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		p, s := e.PrimaryKey.KeyIdString(), e.Subkeys[len(e.Subkeys)-1].PublicKey.KeyIdString()
		bySub := commit(t, e, mail2, oid, nil, 0)
		byPrimary := commit(t, e, mail2, strings.Repeat("b", 40), nil, e.PrimaryKey.KeyId)
		revoke(t, "AAAAAAAAAAAAAAAA", s) // another primary key never binds
		require.True(t, verify(t, bySub).Verified)
		revoke(t, p, s)
		assertRefused(t, verify(t, bySub), "slithub.gpg.key_revoked")
		assert.True(t, verify(t, byPrimary).Verified)
	})

	t.Run("two accounts hold the same subkey", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail4)
		register(t, 4, e)
		s := e.Subkeys[len(e.Subkeys)-1].PublicKey.KeyIdString()
		row := unittest.AssertExistsAndLoadBean(t, &asymkey_model.GPGKey{KeyID: s})
		// the other account's older row
		_, err := db.GetEngine(t.Context()).Where("id = ?", row.ID).Delete(new(asymkey_model.GPGKey))
		require.NoError(t, err)
		require.NoError(t, db.Insert(t.Context(), &asymkey_model.GPGKey{OwnerID: 2, KeyID: s, PrimaryKeyID: "BBBBBBBBBBBBBBBB", Content: row.Content, CanSign: true, Verified: true}))
		row.ID = 0
		require.NoError(t, db.Insert(t.Context(), row))
		// only the rows of the committer's account are judged: the other account's row is never asked about
		real := *sigstate.IsRevoked
		restore := test.MockVariableValue(sigstate.IsRevoked, func(ctx context.Context, p, k string) (bool, error) {
			assert.NotEqual(t, "BBBBBBBBBBBBBBBB", p)
			return real(ctx, p, k)
		})
		v := verify(t, commit(t, e, mail4, oid, nil, 0))
		restore()
		require.True(t, v.Verified, v.Reason)
		assert.EqualValues(t, 4, v.SigningUser.ID)

		// the real owner removes the key; the other account's row stays
		require.EqualValues(t, 1, records(t))
		primary := unittest.AssertExistsAndLoadBean(t, &asymkey_model.GPGKey{KeyID: e.PrimaryKey.KeyIdString()})
		require.NoError(t, asymkey_model.DeleteGPGKey(t.Context(), &user_model.User{ID: 4}, primary.ID))
		after := verify(t, commit(t, e, mail4, oid, nil, 0))
		require.True(t, after.Verified, after.Reason)
		assert.EqualValues(t, 4, after.SigningUser.ID)
	})

	t.Run("the instance key is not judged", func(t *testing.T) {
		prepare(t)
		c := commit(t, newKey(t, mail2), "foreign@example.org", oid, nil, 0)
		v := sigstate.Verify(t.Context(), c, nil, func(context.Context, *git.Commit, *user_model.User) *asymkey_model.CommitVerification {
			return &asymkey_model.CommitVerification{Verified: true, SigningKey: &asymkey_model.GPGKey{KeyID: "CCCCCCCCCCCCCCCC"}, SigningUser: &user_model.User{Name: "instance"}}
		}, nil)
		assert.True(t, v.Verified)
		assert.Equal(t, "instance", v.SlithubDetails.Signer)
		assert.Zero(t, records(t))
	})

	t.Run("an account's row does not take a platform signature away", func(t *testing.T) {
		prepare(t)
		e := newKey(t, "platform@example.org")
		content, err := asymkey_model.Base64EncPubKey(e.PrimaryKey)
		require.NoError(t, err)
		// user4 registered the platform's public key as a subkey of an own key
		require.NoError(t, db.Insert(t.Context(), &asymkey_model.GPGKey{OwnerID: 4, KeyID: e.PrimaryKey.KeyIdString(), PrimaryKeyID: "DDDDDDDDDDDDDDDD", Content: content, CanSign: true, Verified: true}))
		c := commit(t, e, "platform@example.org", oid, nil, e.PrimaryKey.KeyId)
		assertRefused(t, verify(t, c), "slithub.gpg.email_not_identity") // control: not a platform key

		// the image has no gpg: the export of the platform key is a script
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(dir+"/key.asc", []byte(armored(t, e)), 0o600))
		require.NoError(t, os.WriteFile(dir+"/gpg", []byte("#!/bin/sh\ncat '"+dir+"/key.asc'\n"), 0o700))
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		defer test.MockVariableValue(&setting.Repository.Signing.SigningKey, "platform")()
		defer test.MockVariableValue(&setting.Repository.Signing.SigningFormat, git.SigningKeyFormatOpenPGP)()
		v := verify(t, c)
		require.True(t, v.Verified, v.Reason)
		assert.Zero(t, v.SigningKey.OwnerID)
		assert.Zero(t, records(t))
	})

	t.Run("a deactivated address is refused although a record exists", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		c := commit(t, e, mail2, oid, nil, 0)
		require.True(t, verify(t, c).Verified)
		require.EqualValues(t, 1, records(t))
		_, err := db.GetEngine(t.Context()).Where("lower_email = ?", mail2).Cols("is_activated").Update(&user_model.EmailAddress{})
		require.NoError(t, err)
		assertRefused(t, verify(t, c), "slithub.gpg.email_not_identity")
	})

	t.Run("after removal another primary key's revocation does not bind", func(t *testing.T) {
		prepare(t)
		e := newKey(t, mail2)
		register(t, 2, e)
		c := commit(t, e, mail2, oid, nil, 0)
		require.True(t, verify(t, c).Verified)
		revoke(t, "AAAAAAAAAAAAAAAA", e.Subkeys[len(e.Subkeys)-1].PublicKey.KeyIdString())
		key := unittest.AssertExistsAndLoadBean(t, &asymkey_model.GPGKey{KeyID: e.PrimaryKey.KeyIdString()})
		require.NoError(t, asymkey_model.DeleteGPGKey(t.Context(), &user_model.User{ID: 2}, key.ID))
		v := verify(t, c)
		assert.True(t, v.Verified, v.Reason)
	})
}

func TestVerifyOrderX509(t *testing.T) {
	prepare(t)
	result := x509sig.Result{Emails: []string{"USER2@example.com", "nobody@example.org"}, Fingerprint: "F00D", CommonName: "cn"}
	var fail error
	defer test.MockVariableValue(sigstate.VerifyX509, func([]byte, string) (x509sig.Result, error) { return result, fail })()
	run := func(email string, committer int64) *asymkey_model.CommitVerification {
		c := &git.Commit{ID: git.MustIDFromString(oid), Committer: &git.Signature{Name: "x", Email: email}, Signature: &git.CommitSignature{Signature: x509sig.BeginLine + "\n"}}
		var u *user_model.User
		if committer != 0 {
			u = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: committer})
		}
		return sigstate.Verify(t.Context(), c, u, func(context.Context, *git.Commit, *user_model.User) *asymkey_model.CommitVerification {
			t.Fatal("the upstream verification does not read X.509")
			return nil
		}, nil)
	}

	v := run(mail2, 2)
	require.True(t, v.Verified, v.Reason)
	assert.EqualValues(t, 2, v.SigningUser.ID)
	assert.Equal(t, sigdetail.Details{Type: "X.509", Fingerprint: "F00D", Signer: "user2"}, *v.SlithubDetails)
	for _, model := range []repo_model.TrustModelType{repo_model.DefaultTrustModel, repo_model.CollaboratorTrustModel, repo_model.CommitterTrustModel, repo_model.CollaboratorCommitterTrustModel} {
		require.NoError(t, asymkey_model.CalculateTrustStatus(v, model, func(*user_model.User) (bool, error) { return true, nil }, nil))
	}

	assert.Equal(t, "slithub.x509.email_mismatch", run(mail4, 4).Reason)
	assert.Equal(t, "slithub.x509.no_account", run("nobody@example.org", 0).Reason)
	assert.Equal(t, "slithub.x509.no_account", run(mail2, 4).Reason, "another account than the committer")
	fail, result = errors.New("bad"), x509sig.Result{Reason: "slithub.x509.untrusted"}
	v = run(mail2, 2)
	assert.Equal(t, "slithub.x509.untrusted", v.Reason)
	assert.False(t, v.Verified)
}
