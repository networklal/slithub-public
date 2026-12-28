// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/csv"
	"errors"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func newSSHKey(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	k, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func prepareInventory(t *testing.T) *[]*sender_service.Message {
	prepare(t)
	translation.InitLocales(t.Context())
	var sent []*sender_service.Message
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))
	t.Cleanup(test.MockVariableValue(&setting.SSH.StartBuiltinServer, true)) // no authorized_keys file in tests
	// the queue runs the job in place
	t.Cleanup(test.MockVariableValue(&pushBulk, func(job BulkJob) error { runBulk(t.Context(), job); return nil }))
	return &sent
}

func addKey(t *testing.T, owner int64, name string) *asymkey_model.PublicKey {
	k, err := asymkey_model.AddPublicKey(t.Context(), owner, name, newSSHKey(t), 0, false)
	require.NoError(t, err)
	return k
}

// addTypedKey inserts a deploy (2) or principal (3) public_key row.
func addTypedKey(t *testing.T, owner int64, name string, typ asymkey_model.KeyType) int64 {
	k := &asymkey_model.PublicKey{OwnerID: owner, Name: name, Fingerprint: "SHA256:" + name, Content: name, Mode: 1, Type: typ}
	require.NoError(t, db.Insert(t.Context(), k))
	return k.ID
}

func addTok(t *testing.T, uid int64, name string) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: auth_model.AccessTokenScopeReadUser}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok
}

func revokeErr(ctx context.Context, doer *user_model.User, typ string, id int64) error {
	_, err := Revoke(ctx, doer, typ, id)
	return err
}

func count(t *testing.T, bean any, cond string, args ...any) int64 {
	n, err := db.GetEngine(t.Context()).Where(cond, args...).Count(bean)
	require.NoError(t, err)
	return n
}

func TestInventoryNonAdminDenied(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	u := load(t, 2)
	_, _, err := Counts(ctx, u)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, _, err = List(ctx, u, ListOptions{Type: slithub_credential_model.TypeAccessToken})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorIs(t, WriteCSV(ctx, u, &bytes.Buffer{}, nil), util.ErrPermissionDenied)
	assert.ErrorIs(t, revokeErr(ctx, u, slithub_credential_model.TypeAccessToken, 1), util.ErrPermissionDenied)
	assert.ErrorIs(t, BulkDelete(ctx, u, BulkOptions{AllUsers: true}), util.ErrPermissionDenied)
	assert.ErrorIs(t, BulkDelete(ctx, nil, BulkOptions{AllUsers: true}), util.ErrPermissionDenied)

	_, _, err = List(ctx, load(t, 1), ListOptions{Type: "nope"})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "type: rule enum")
	_, _, err = List(ctx, load(t, 1), ListOptions{Type: slithub_credential_model.TypeSSHKey, Owner: "no-such-user"})
	assert.ErrorIs(t, err, util.ErrNotExist)
	counts, capValue, err := Counts(ctx, load(t, 1))
	require.NoError(t, err)
	assert.EqualValues(t, 10000, capValue)
	assert.Positive(t, counts[slithub_credential_model.TypeAccessToken])
}

func TestRevokeTokenFromInventory(t *testing.T) {
	sent := prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	tok := addTok(t, 2, "inv-tok")
	require.NoError(t, revokeErr(ctx, admin, slithub_credential_model.TypeAccessToken, tok.ID))
	rec, err := slithub_credential_model.GetTokenRecord(ctx, tok.ID)
	require.NoError(t, err)
	assert.Positive(t, rec.RevokedUnix)
	assert.Equal(t, slithub_credential_model.RevokeReasonAdmin, rec.RevokeReason)
	assert.Equal(t, 1, events(t, "token_revoke"))
	assert.False(t, slithub_credential_model.TokenUsable(ctx, tok.ID))
	require.Len(t, *sent, 1)
	assert.Contains(t, (*sent)[0].Subject, "inv-tok")

	err = revokeErr(ctx, admin, slithub_credential_model.TypeAccessToken, tok.ID)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "token: rule revoked")
	assert.ErrorIs(t, revokeErr(ctx, admin, slithub_credential_model.TypeAccessToken, 999999), util.ErrNotExist)
}

func TestDeleteKeyFromInventory(t *testing.T) {
	sent := prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	k := addKey(t, 2, "inv-key")
	require.NoError(t, db.Insert(ctx, &slithub_credential_model.KeyExpiry{KeyID: k.ID, ExpiresUnix: timeutil.TimeStampNow() + 3600}))
	require.NoError(t, revokeErr(ctx, admin, slithub_credential_model.TypeSSHKey, k.ID))
	assert.Zero(t, count(t, new(asymkey_model.PublicKey), "id = ?", k.ID))
	assert.Zero(t, count(t, new(slithub_credential_model.KeyExpiry), "key_id = ?", k.ID))
	assert.Equal(t, 1, events(t, ActionSSHKeyDelete))
	require.Len(t, *sent, 1)
	assert.Contains(t, (*sent)[0].Subject, "inv-key")

	dk := addTypedKey(t, 2, "deploy-x", asymkey_model.KeyTypeDeploy)
	assert.ErrorIs(t, revokeErr(ctx, admin, slithub_credential_model.TypeSSHKey, dk), util.ErrNotExist)
	err := revokeErr(ctx, admin, slithub_credential_model.TypeGPGKey, 1)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "type: rule revocable")
}

func TestBulkDeleteOneUser(t *testing.T) {
	sent := prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	t1 := addTok(t, 4, "u4-a")
	k1 := addKey(t, 4, "u4-k")
	other := addTok(t, 5, "u5-a")
	dk := addTypedKey(t, 4, "u4-deploy", asymkey_model.KeyTypeDeploy)
	require.NoError(t, BulkDelete(ctx, admin, BulkOptions{Owner: load(t, 4).Name}))
	assert.Zero(t, count(t, new(auth_model.AccessToken), "id = ?", t1.ID))
	assert.Zero(t, count(t, new(asymkey_model.PublicKey), "id = ?", k1.ID))
	assert.EqualValues(t, 1, count(t, new(auth_model.AccessToken), "id = ?", other.ID))
	assert.EqualValues(t, 1, count(t, new(asymkey_model.PublicKey), "id = ?", dk), "deploy keys stay")
	assert.Equal(t, 1, events(t, ActionCredentialBulkQueue))
	assert.Equal(t, 1, events(t, ActionCredentialBulkDelete))
	assert.Empty(t, *sent, "a bulk deletion mails nobody")
}

func TestBulkDeleteOneTypeAllUsers(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	t4, t5 := addTok(t, 4, "a4"), addTok(t, 5, "a5")
	k4, k5 := addKey(t, 4, "k4"), addKey(t, 5, "k5")
	require.NoError(t, BulkDelete(ctx, admin, BulkOptions{AllUsers: true, Types: []string{slithub_credential_model.TypeSSHKey}}))
	assert.Zero(t, count(t, new(asymkey_model.PublicKey), "id IN (?, ?)", k4.ID, k5.ID))
	assert.EqualValues(t, 2, count(t, new(auth_model.AccessToken), "id IN (?, ?)", t4.ID, t5.ID), "their tokens stay")
}

func TestBulkDeleteAllUsers(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	set(t, registry.KeyCredentialBulkBatchSize, int64(2))
	t.Cleanup(func() { registry.Replace(nil) }) // A-88: the cached value goes with the test
	var toks []int64
	for _, uid := range []int64{4, 5} {
		for _, n := range []string{"x", "y"} {
			tok := addTok(t, uid, n+"-all")
			toks = append(toks, tok.ID)
			require.NoError(t, db.Insert(ctx, &slithub_credential_model.TokenExpiry{TokenID: tok.ID, ExpiresUnix: timeutil.TimeStampNow() + 3600}))
			require.NoError(t, slithub_credential_model.SaveTokenRecord(ctx, &slithub_credential_model.TokenRecord{TokenID: tok.ID, Description: "d"}))
			require.NoError(t, db.Insert(ctx, &slithub_credential_model.TokenUse{TokenID: tok.ID, IP: "10.0.0.1", UsedUnix: 1}))
		}
	}
	k4, k5 := addKey(t, 4, "all-k4"), addKey(t, 5, "all-k5")
	dk := addTypedKey(t, 4, "all-deploy", asymkey_model.KeyTypeDeploy)
	pr := addTypedKey(t, 4, "all-principal", asymkey_model.KeyTypePrincipal)
	// a token created after the request (cutoff) stays
	late := addTok(t, 4, "late")
	_, err := db.GetEngine(ctx).Exec("UPDATE access_token SET created_unix = ? WHERE id = ?", int64(timeutil.TimeStampNow())+3600, late.ID)
	require.NoError(t, err)
	before := count(t, new(auth_model.AccessToken), "1=1")

	require.NoError(t, BulkDelete(ctx, admin, BulkOptions{AllUsers: true}))
	assert.Zero(t, count(t, new(auth_model.AccessToken), "id <> ?", late.ID))
	assert.EqualValues(t, 1, count(t, new(auth_model.AccessToken), "id = ?", late.ID))
	assert.Zero(t, count(t, new(asymkey_model.PublicKey), "id IN (?, ?)", k4.ID, k5.ID))
	assert.Zero(t, count(t, new(asymkey_model.PublicKey), "type = ?", asymkey_model.KeyTypeUser))
	assert.EqualValues(t, 2, count(t, new(asymkey_model.PublicKey), "id IN (?, ?)", dk, pr))
	for _, bean := range []any{new(slithub_credential_model.TokenExpiry), new(slithub_credential_model.TokenRecord), new(slithub_credential_model.TokenUse)} {
		assert.Zero(t, count(t, bean, "token_id IN (?, ?, ?, ?)", toks[0], toks[1], toks[2], toks[3]))
	}
	// every token but the late one and every user key, in batches of two
	deleted := before - 1 + 3 // the fixture user key 1 plus k4, k5
	assert.Equal(t, 1, events(t, ActionCredentialBulkQueue))
	assert.Equal(t, int((deleted+1)/2), events(t, ActionCredentialBulkDelete))
}

func TestBulkDeleteValidation(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	admin := load(t, 1)
	err := BulkDelete(ctx, admin, BulkOptions{})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "owner: rule required")
	err = BulkDelete(ctx, admin, BulkOptions{Owner: "user2", AllUsers: true})
	assert.ErrorContains(t, err, "all_users: rule exclusive")
	err = BulkDelete(ctx, admin, BulkOptions{Owner: "user2", Types: []string{slithub_credential_model.TypeGPGKey}})
	assert.ErrorContains(t, err, "types: rule bulk_types")
	err = BulkDelete(ctx, admin, BulkOptions{Owner: "no-such-user"})
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.ErrorContains(t, err, "owner: user does not exist")
	assert.Zero(t, events(t, ActionCredentialBulkQueue))
}

func TestWriteCSV(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	tok := addTok(t, 2, "=evil")
	var buf bytes.Buffer
	require.NoError(t, WriteCSV(ctx, load(t, 1), &buf, nil))
	body := buf.String()
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	require.NoError(t, err)
	assert.Equal(t, CSVHeader, rows[0])
	var found []string
	for _, r := range rows[1:] {
		if r[0] == slithub_credential_model.TypeAccessToken && r[3] == "'=evil" {
			found = r
		}
	}
	require.NotNil(t, found, "formula cell escaped")
	assert.Equal(t, tok.TokenHash, found[7])
	assert.NotContains(t, body, tok.Token)
	assert.NotContains(t, body, tok.TokenSalt)
	assert.NotContains(t, body, tok.TokenLastEight)
	assert.Equal(t, 1, events(t, ActionCredentialExport))
}

// TestRevokeOwnTokenFromInventoryStoresAdmin: BR-IAM-06-027 #9 an administrator revoking their own token from the
// inventory stores reason admin.
func TestRevokeOwnTokenFromInventoryStoresAdmin(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	tok := addTok(t, 1, "own-tok")
	require.NoError(t, revokeErr(ctx, load(t, 1), slithub_credential_model.TypeAccessToken, tok.ID))
	rec, err := slithub_credential_model.GetTokenRecord(ctx, tok.ID)
	require.NoError(t, err)
	assert.Equal(t, slithub_credential_model.RevokeReasonAdmin, rec.RevokeReason)
}

// TestRevokeFromInventoryReportsMailFailure: BR-IAM-06-027 #10 the revoke reports an owner who could not be notified.
func TestRevokeFromInventoryReportsMailFailure(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	tok := addTok(t, 2, "nomail-tok")
	defer test.MockVariableValue(&setting.MailService, nil)()
	notified, err := Revoke(ctx, load(t, 1), slithub_credential_model.TypeAccessToken, tok.ID)
	require.NoError(t, err)
	assert.False(t, notified)
	assert.False(t, slithub_credential_model.TokenUsable(ctx, tok.ID))

	tok2 := addTok(t, 2, "mail-tok")
	notified, err = Revoke(ctx, load(t, 1), slithub_credential_model.TypeAccessToken, tok2.ID)
	require.NoError(t, err)
	assert.False(t, notified, "still no mail service")
}

type failWriter struct{ writes int }

func (w *failWriter) Write([]byte) (int, error) { w.writes++; return 0, errors.New("broken pipe") }

// TestWriteCSVRecordsBeforeBody: the event is recorded before the body with the inventory count; an audit failure
// writes nothing (X10-15).
func TestWriteCSVRecordsBeforeBody(t *testing.T) {
	prepareInventory(t)
	ctx := t.Context()
	addTok(t, 2, "body-tok")
	counts, err := slithub_credential_model.CountInventory(ctx)
	require.NoError(t, err)
	var want int64
	for _, n := range counts {
		want += n
	}
	started := false
	require.NoError(t, WriteCSV(ctx, load(t, 1), &failWriter{}, func() { started = true }))
	assert.True(t, started)
	assert.Equal(t, 1, events(t, ActionCredentialExport))
	e := &audit_model.Event{}
	has, err := db.GetEngine(ctx).Where("action = ?", string(ActionCredentialExport)).Get(e)
	require.NoError(t, err)
	require.True(t, has)
	md := audit_model.DecodeMetadata(e.Metadata)
	assert.EqualValues(t, want, md["after"].(map[string]any)["rows"])

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	w := &failWriter{}
	started = false
	assert.Error(t, WriteCSV(cancelled, load(t, 1), w, func() { started = true }))
	assert.Zero(t, w.writes)
	assert.False(t, started)
}

// TestWriteCSVNeutralisesFormulas: BR-IAM-06-027 #8 a credential CSV cell that starts with = + - or @ is neutralised.
func TestWriteCSVNeutralisesFormulas(t *testing.T) {
	prepareInventory(t)
	addTok(t, 2, "=x")
	var buf bytes.Buffer
	require.NoError(t, WriteCSV(t.Context(), load(t, 1), &buf, nil))
	assert.Contains(t, buf.String(), ",'=x,")
}
