// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gpgkey

import (
	"bytes"
	"context"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/gpgkeystate"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var cfg = &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}

const mail = "user2@example.com"

func newKey(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("k", "", mail, cfg)
	require.NoError(t, err)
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

func revokeSubkey(t *testing.T, e *openpgp.Entity) string {
	t.Helper()
	sk := &e.Subkeys[len(e.Subkeys)-1]
	require.NoError(t, e.RevokeSubkey(sk, packet.KeyCompromised, "", cfg))
	return sk.PublicKey.KeyIdString()
}

func prepare(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(gpgkeystate.Revocation), new(asymkey_model.GPGKey), new(asymkey_model.GPGKeyImport)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func add(t *testing.T, uid int64, content string) ([]*asymkey_model.GPGKey, Outcome, error) {
	t.Helper()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	return Add(t.Context(), u, u, content, "", "")
}

func count(t *testing.T, bean any) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Count(bean)
	require.NoError(t, err)
	return n
}

func events(t *testing.T) []*audit_model.Event {
	t.Helper()
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionRevoke)).Find(&es))
	return es
}

func isRevoked(t *testing.T, p, k string) bool {
	t.Helper()
	ok, err := gpgkeystate.IsRevoked(t.Context(), p, k)
	require.NoError(t, err)
	return ok
}

func TestGoCryptoRevocation(t *testing.T) {
	e := newKey(t)
	s := revokeSubkey(t, e)
	list, err := asymkey_model.CheckArmoredGPGKeyString(armored(t, e))
	require.NoError(t, err)
	primary, subs := gpgkeystate.Revocations(list[0])
	assert.False(t, primary)
	assert.Equal(t, []string{s}, subs)

	require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
	list, err = asymkey_model.CheckArmoredGPGKeyString(armored(t, e))
	require.NoError(t, err, "a revoked key is accepted")
	primary, _ = gpgkeystate.Revocations(list[0])
	assert.True(t, primary)
	for _, ident := range list[0].Identities {
		assert.False(t, ident.Revoked(cfg.Now()), "the user IDs of a revoked key are not revoked (M1)")
	}

	// a revocation made by another key is refused, at parse or by the verification
	forger, victim := newKey(t), newKey(t)
	require.NoError(t, forger.RevokeKey(packet.KeyCompromised, "", cfg))
	victim.Revocations = forger.Revocations
	list, err = asymkey_model.CheckArmoredGPGKeyString(armored(t, victim))
	if err == nil {
		primary, _ = gpgkeystate.Revocations(list[0])
		assert.False(t, primary)
	}
}

func TestAddRevoked(t *testing.T) {
	t.Run("owner revokes the primary key", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		p := e.PrimaryKey.KeyIdString()
		keys, outcome, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, Added, outcome)
		rows := count(t, new(asymkey_model.GPGKey))
		assert.Empty(t, events(t))

		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		_, _, err = add(t, 4, armored(t, e))
		assert.True(t, asymkey_model.IsErrGPGKeyIDAlreadyUsed(err), "another account: %v", err)
		assert.Zero(t, count(t, new(gpgkeystate.Revocation)))

		for range 2 { // the second upload is a no-op
			again, outcome, err := add(t, 2, armored(t, e))
			require.NoError(t, err)
			assert.Equal(t, KeyRevoked, outcome)
			assert.Equal(t, keys[0].ID, again[0].ID)
			assert.NotEmpty(t, again[0].SubsKey)
			assert.EqualValues(t, 1, count(t, new(gpgkeystate.Revocation)))
		}
		assert.Equal(t, rows, count(t, new(asymkey_model.GPGKey)))
		require.Len(t, events(t), 1)
		assert.Contains(t, events(t)[0].Metadata, p)

		// removed, then uploaded again: stored, and still revoked
		require.NoError(t, asymkey_model.DeleteGPGKey(t.Context(), &user_model.User{ID: 2}, keys[0].ID))
		_, outcome, err = add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, Added, outcome)
		assert.True(t, isRevoked(t, p, p))
		assert.EqualValues(t, 1, count(t, new(gpgkeystate.Revocation)))
		assert.Contains(t, RevokedIDs(t.Context(), []*asymkey_model.GPGKey{{KeyID: p}}), p)
	})

	t.Run("subkeys", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		p := e.PrimaryKey.KeyIdString()
		_, _, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		s := revokeSubkey(t, e)
		_, outcome, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, SubkeysRevoked, outcome)
		assert.True(t, isRevoked(t, p, s))
		assert.False(t, isRevoked(t, p, p))
		_, _, err = add(t, 2, armored(t, e))
		assert.True(t, asymkey_model.IsErrGPGKeyIDAlreadyUsed(err), "%v", err)
		assert.Len(t, events(t), 1)
	})

	t.Run("a new subkey revocation of an already revoked key is recorded", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		p := e.PrimaryKey.KeyIdString()
		_, _, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		_, err = gpgkeystate.Revoke(t.Context(), 2, p, []string{p})
		require.NoError(t, err)
		s := revokeSubkey(t, e)
		_, outcome, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, SubkeysRevoked, outcome)
		assert.EqualValues(t, 2, count(t, new(gpgkeystate.Revocation)))
		assert.True(t, isRevoked(t, p, s))
	})

	t.Run("an unregistered revoked key is stored revoked", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		_, outcome, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, Added, outcome)
		assert.True(t, isRevoked(t, e.PrimaryKey.KeyIdString(), e.PrimaryKey.KeyIdString()))
		assert.Len(t, events(t), 1)
	})

	t.Run("a registered and a new key in one text change nothing", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		_, _, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		_, _, err = add(t, 2, armored(t, e, newKey(t)))
		assert.True(t, asymkey_model.IsErrGPGKeyIDAlreadyUsed(err), "%v", err)
		assert.Zero(t, count(t, new(gpgkeystate.Revocation)))
		assert.Empty(t, events(t))
	})

	t.Run("a failed revocation write stores no key", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_audit_model.ChainHead))
		require.NoError(t, err)
		_, _, err = add(t, 2, armored(t, e))
		require.Error(t, err)
		assert.Zero(t, count(t, new(asymkey_model.GPGKey)))
		assert.Zero(t, count(t, new(gpgkeystate.Revocation)))
	})

	t.Run("a revocation binds under its own primary key only", func(t *testing.T) {
		prepare(t)
		q := newKey(t)
		require.NoError(t, q.RevokeKey(packet.KeyCompromised, "", cfg))
		_, _, err := add(t, 2, armored(t, q))
		require.NoError(t, err)
		victim := strings.Repeat("A", 16)
		assert.False(t, isRevoked(t, victim, victim))
		assert.False(t, isRevoked(t, victim, q.PrimaryKey.KeyIdString()))

		// q lists v's key ID as a subkey of its own, and revokes itself and that pair: v's own pair stays good
		qID, vID := q.PrimaryKey.KeyIdString(), strings.Repeat("B", 16)
		require.NoError(t, db.Insert(t.Context(), &asymkey_model.GPGKey{OwnerID: 4, KeyID: vID, Content: "v"}))
		require.NoError(t, db.Insert(t.Context(), &asymkey_model.GPGKey{OwnerID: 2, KeyID: vID, PrimaryKeyID: qID, Content: "v"}))
		_, err = gpgkeystate.Revoke(t.Context(), 2, qID, []string{qID, vID})
		require.NoError(t, err)
		assert.False(t, isRevoked(t, vID, vID))
	})

	t.Run("first upload with an old revoked subkey", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		s := revokeSubkey(t, e)
		_, outcome, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		assert.Equal(t, Added, outcome)
		assert.True(t, isRevoked(t, e.PrimaryKey.KeyIdString(), s))
		assert.EqualValues(t, 1, count(t, new(gpgkeystate.Revocation)))
		assert.Len(t, events(t), 1)
	})

	t.Run("a copy without the revocation does not lift it", func(t *testing.T) {
		prepare(t)
		e := newKey(t)
		p, unrevoked := e.PrimaryKey.KeyIdString(), armored(t, e)
		require.NoError(t, e.RevokeKey(packet.KeyCompromised, "", cfg))
		keys, _, err := add(t, 2, armored(t, e))
		require.NoError(t, err)
		require.NoError(t, asymkey_model.DeleteGPGKey(t.Context(), &user_model.User{ID: 2}, keys[0].ID))
		_, outcome, err := add(t, 2, unrevoked)
		require.NoError(t, err)
		assert.Equal(t, Added, outcome)
		assert.True(t, isRevoked(t, p, p))
		assert.EqualValues(t, 1, count(t, new(gpgkeystate.Revocation)))
	})

	t.Run("another key's revocation", func(t *testing.T) {
		prepare(t)
		forger, victim := newKey(t), newKey(t)
		require.NoError(t, forger.RevokeKey(packet.KeyCompromised, "", cfg))
		victim.Revocations = forger.Revocations
		_, _, err := add(t, 2, armored(t, victim))
		assert.True(t, asymkey_model.IsErrGPGKeyParsing(err), "%v", err)
		assert.Zero(t, count(t, new(gpgkeystate.Revocation)))
		assert.Empty(t, events(t))
	})

	t.Run("a text above the size limit", func(t *testing.T) {
		prepare(t)
		text := armored(t, newKey(t))
		_, _, err := add(t, 2, text+strings.Repeat("\n", MaxContentBytes))
		assert.True(t, asymkey_model.IsErrGPGKeyParsing(err), "%v", err)
		assert.Zero(t, count(t, new(asymkey_model.GPGKey)))
		assert.Empty(t, events(t))
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := gpgkeystate.IsRevoked(ctx, "A", "A")
		assert.Error(t, err)
	})
}

// X27: each added key leaves one event, by the web page and REST alike.
func TestAddEvent(t *testing.T) {
	prepare(t)
	_, _, err := add(t, 2, armored(t, newKey(t)))
	require.NoError(t, err)
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(audit_model.UserKeyGPGAdd)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
