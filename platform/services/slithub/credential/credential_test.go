// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/serviceaccount"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

var testKey = func() string {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}()

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_setting_model.Setting), new(slithub_credential_model.TokenExpiry), new(slithub_credential_model.KeyExpiry),
		new(slithub_credential_model.TokenRecord), new(slithub_credential_model.TokenUse), new(serviceaccount.ServiceAccount)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func set(t *testing.T, key string, v any) {
	require.NoError(t, slithub_setting.SetMany(t.Context(), load(t, 1), slithub_setting.ScopeInstance(), map[string]any{key: v}))
}

func load(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func events(t *testing.T, action audit_model.Action) int {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return int(n)
}

func in(d time.Duration) *time.Time {
	v := time.Now().Add(d)
	return &v
}

func TestNewAccessTokenPermission(t *testing.T) {
	prepare(t)
	set(t, registry.KeyTokenExpiryRequired, false) // A-56 default on; this test is about the owner check
	ctx := t.Context()
	err := NewAccessToken(ctx, load(t, 4), &auth_model.AccessToken{UID: 2, Name: "p1", Scope: "all"}, nil, "")
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{UID: 2, Name: "p1"})
	require.NoError(t, NewAccessToken(ctx, load(t, 2), &auth_model.AccessToken{UID: 2, Name: "p2", Scope: "all"}, nil, ""))
	require.NoError(t, NewAccessToken(ctx, load(t, 1), &auth_model.AccessToken{UID: 2, Name: "p3", Scope: "all"}, nil, ""))
}

func TestNewAccessTokenRules(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u := load(t, 2)
	set(t, registry.KeyTokenExpiryRequired, true)
	err := NewAccessToken(ctx, u, &auth_model.AccessToken{UID: 2, Name: "r1", Scope: "all"}, nil, "")
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent))
	assert.ErrorContains(t, err, "expires_at: rule required: an expiry date is required for new access tokens")
	assert.ErrorContains(t, NewAccessToken(ctx, u, &auth_model.AccessToken{UID: 2, Name: "r2", Scope: "all"}, in(-time.Hour), ""), "expires_at: rule min")
	assert.ErrorContains(t, NewAccessToken(ctx, u, &auth_model.AccessToken{UID: 2, Name: "r3", Scope: "all"}, in(400*day), ""), "expires_at: rule max: the expiry is more than 365 days ahead (token.max_lifetime_days)")

	tok := &auth_model.AccessToken{UID: 2, Name: "r4", Scope: "all"}
	require.NoError(t, NewAccessToken(ctx, u, tok, in(30*day), ""))
	assert.True(t, hasRow(t, "slithub_token_expiry", "token_id", tok.ID))
	assert.Equal(t, 1, events(t, ActionTokenExpirySet))
	assert.True(t, slithub_credential_model.TokenUsable(ctx, tok.ID))
}

func TestAddPublicKeyPermission(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := AddPublicKey(ctx, load(t, 4), 2, "k1", testKey, in(30*day))
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	k, err := AddPublicKey(ctx, load(t, 1), 2, "k2", testKey, in(30*day))
	require.NoError(t, err)
	require.NoError(t, asymkeyDelete(t, k.ID))
	_, err = AddPublicKey(ctx, load(t, 2), 2, "k3", testKey, in(30*day))
	require.NoError(t, err)
}

func asymkeyDelete(t *testing.T, id int64) error {
	_, err := db.GetEngine(t.Context()).Exec("DELETE FROM public_key WHERE id = ?", id)
	return err
}

func TestAddPublicKeyRules(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u := load(t, 2)
	_, err := AddPublicKey(ctx, u, 2, "n1", testKey, nil)
	assert.ErrorContains(t, err, "expires_at: rule required: an expiry date is required for new SSH keys")

	set(t, registry.KeySSHKeyExpiryRequired, false)
	k, err := AddPublicKey(ctx, u, 2, "n2", testKey, nil)
	require.NoError(t, err)
	assert.False(t, hasRow(t, "slithub_key_expiry", "key_id", k.ID))
	assert.Zero(t, events(t, ActionKeyExpirySet))
	require.NoError(t, asymkeyDelete(t, k.ID))

	k, err = AddPublicKey(ctx, u, 2, "n3", testKey, in(30*day))
	require.NoError(t, err)
	assert.True(t, hasRow(t, "slithub_key_expiry", "key_id", k.ID))
	assert.Equal(t, 1, events(t, ActionKeyExpirySet))
}

func newBot(t *testing.T, name string) *user_model.User {
	bot := &user_model.User{Name: name, LowerName: name, Email: name + "@example.com", Type: user_model.UserTypeBot, IsActive: true}
	require.NoError(t, db.Insert(t.Context(), bot))
	return bot
}

func token(t *testing.T, uid int64, name string, ageDays int64) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: "all"}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	_, err := db.GetEngine(t.Context()).Exec("UPDATE access_token SET created_unix = created_unix - ?, updated_unix = updated_unix - ? WHERE id = ?", ageDays*86400, ageDays*86400, tok.ID)
	require.NoError(t, err)
	return tok
}

func TestCleanup(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	old := token(t, 2, "aged", 367)
	fresh := token(t, 2, "fresh", 1)
	bot := newBot(t, "slithub-bot-a")
	botTok := token(t, bot.ID, "bt", 31)
	keeper := newBot(t, "slithub-bot-b")
	token(t, keeper.ID, "kt", 31)
	require.NoError(t, db.Insert(ctx, &repo_model.Repository{OwnerID: keeper.ID, OwnerName: keeper.Name, Name: "kept", LowerName: "kept"}))

	assert.True(t, errors.Is(Cleanup(ctx, load(t, 2)), util.ErrPermissionDenied))
	require.NoError(t, Cleanup(ctx, nil))

	// part (a) keeps the record: the row stays, revoked with reason max_lifetime, and never authenticates again
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: old.ID})
	rec, err := slithub_credential_model.GetTokenRecord(ctx, old.ID)
	require.NoError(t, err)
	assert.Positive(t, int64(rec.RevokedUnix))
	assert.Equal(t, slithub_credential_model.RevokeReasonMaxLifetime, rec.RevokeReason)
	assert.False(t, slithub_credential_model.TokenUsable(ctx, old.ID))
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: fresh.ID})
	// part (b) still hard-deletes the inactive bot token and writes no record
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{ID: botTok.ID})
	assert.False(t, hasRow(t, "slithub_token_record", "token_id", botTok.ID))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: bot.ID})
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: keeper.ID})
	assert.GreaterOrEqual(t, events(t, slithub_token.ActionTokenRevoke), 3)
	n, err := db.GetEngine(ctx).Where("action = ? AND metadata LIKE ?", string(slithub_token.ActionTokenRevoke), "%bot_inactive%").Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Positive(t, n)

	// a second run does not revoke the kept record again
	before := events(t, slithub_token.ActionTokenRevoke)
	require.NoError(t, Cleanup(ctx, nil))
	assert.Equal(t, before, events(t, slithub_token.ActionTokenRevoke))
	assert.Equal(t, 1, events(t, ActionBotDelete))

	// 0 keeps bot tokens forever
	set(t, registry.KeyTokenBotInactiveDays, int64(0))
	b2 := newBot(t, "slithub-bot-c")
	t2 := token(t, b2.ID, "t2", 31)
	require.NoError(t, Cleanup(ctx, load(t, 1)))
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: t2.ID})
}

func hasRow(t *testing.T, table, col string, id int64) bool {
	ok, err := db.GetEngine(t.Context()).Table(table).Where(col+" = ?", id).Exist()
	require.NoError(t, err)
	return ok
}

func TestNewAccessTokenServiceAccount(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	sa := newBot(t, "slithub-sa-org3")
	require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: sa.ID, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 1, CreatedUnix: 1}))
	admin := load(t, 1)

	err := NewAccessToken(ctx, admin, &auth_model.AccessToken{UID: sa.ID, Name: "s1", Scope: "all"}, nil, "")
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent))
	assert.ErrorContains(t, err, "expires_at: rule required: an expiry date is required for service account tokens (service_account.token_no_expiry)")
	set(t, registry.KeyServiceAccountTokenNoExpiry, true)
	require.NoError(t, NewAccessToken(ctx, admin, &auth_model.AccessToken{UID: sa.ID, Name: "s2", Scope: "all"}, nil, "ci"))
	rec := &slithub_credential_model.TokenRecord{}
	has, err := db.GetEngine(ctx).Where("token_id = (SELECT id FROM access_token WHERE uid = ? AND name = ?)", sa.ID, "s2").Get(rec)
	require.NoError(t, err)
	assert.True(t, has)
	assert.Equal(t, "ci", rec.Description)

	set(t, registry.KeyTokenSAMaxLifetimeDays, int64(10))
	assert.ErrorContains(t, NewAccessToken(ctx, admin, &auth_model.AccessToken{UID: sa.ID, Name: "s3", Scope: "all"}, in(20*day), ""),
		"expires_at: rule max: the expiry is more than 10 days ahead (token.sa_max_lifetime_days)")
	// the owner of organisation 3 manages its organisation-level account (D1)
	s4 := &auth_model.AccessToken{UID: sa.ID, Name: "s4", Scope: "all"}
	require.NoError(t, NewAccessToken(ctx, load(t, 2), s4, in(5*day), ""))
	// R8: the creation by the organisation owner is recorded with the token ID and without the value
	ev := &audit_model.Event{}
	has, err = db.GetEngine(ctx).Where("action = ? AND actor_id = ?", string(slithub_token.ActionTokenCreate), int64(2)).Get(ev)
	require.NoError(t, err)
	require.True(t, has)
	meta := audit_model.DecodeMetadata(ev.Metadata)
	assert.Equal(t, "s4", meta["token"])
	after, _ := meta["after"].(map[string]any)
	assert.EqualValues(t, s4.ID, after["token_id"])
	assert.EqualValues(t, sa.ID, after["owner_id"])
	assert.NotEmpty(t, s4.Token)
	assert.NotContains(t, ev.Metadata, s4.Token)
	err = NewAccessToken(ctx, load(t, 4), &auth_model.AccessToken{UID: sa.ID, Name: "s5", Scope: "all"}, in(5*day), "")
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
}

// X13-30: the inactive-bot sweep keeps installable-app bots and S26 resource-token bots with their tokens.
func TestSweepKeepsAppAndResourceBots(t *testing.T) {
	prepareResource(t)
	ctx := t.Context()
	set(t, registry.KeyTokenBotInactiveDays, int64(30)) // A-154 precondition: the sweep runs with a 30-day window
	admin := load(t, 1)
	t.Cleanup(func() { // A-88: restore the default (t.Context is cancelled in cleanups)
		require.NoError(t, slithub_setting.Unset(context.Background(), admin, slithub_setting.ScopeInstance(), registry.KeyTokenBotInactiveDays))
	})
	u2 := load(t, 2)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	in30 := time.Now().Add(30 * day)
	res, err := CreateResourceToken(ctx, u2, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject, Repo: repo1, Name: "sweep-a", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE access_token SET created_unix = created_unix - ?, updated_unix = updated_unix - ? WHERE uid = ?", 31*86400, 31*86400, res.Bot.ID)
	require.NoError(t, err)
	appBot := newBot(t, "slithub-app-bot")
	require.NoError(t, db.Insert(ctx, &slithub_apps_model.App{Name: "sweep-app", Visibility: "public", BotID: appBot.ID}))
	appTok := token(t, appBot.ID, "at", 31)
	plain := newBot(t, "slithub-plain-bot")
	plainTok := token(t, plain.ID, "pt", 31)

	require.NoError(t, Cleanup(ctx, nil))
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: appTok.ID})
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: appBot.ID})
	n, err := db.GetEngine(ctx).Where("uid = ?", res.Bot.ID).Count(new(auth_model.AccessToken))
	require.NoError(t, err)
	assert.Positive(t, n, "the resource-token bot keeps its token")
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{ID: plainTok.ID})

	_, err = CreateResourceToken(ctx, u2, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject, Repo: repo1, Name: "sweep-b", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err, "a new resource token is minted after the sweep")
}

// X14-09: the displayed expiry rule follows the owner kind (BR-ADMIN-01-021 Rule 1).
func TestExpiryRuleServiceAccount(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	set(t, registry.KeyTokenExpiryRequired, true)
	set(t, registry.KeyTokenMaxLifetimeDays, int64(30))
	req, maxDays, err := ExpiryRule(ctx, 2)
	require.NoError(t, err)
	assert.True(t, req)
	assert.EqualValues(t, 30, maxDays)

	sa := newBot(t, "slithub-sa-rule")
	require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: sa.ID, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 1, CreatedUnix: 1}))
	set(t, registry.KeyTokenSAMaxLifetimeDays, int64(10))
	req, maxDays, err = ExpiryRule(ctx, sa.ID)
	require.NoError(t, err)
	assert.True(t, req)
	assert.EqualValues(t, 10, maxDays)
	set(t, registry.KeyServiceAccountTokenNoExpiry, true)
	req, _, err = ExpiryRule(ctx, sa.ID)
	require.NoError(t, err)
	assert.False(t, req)
}
