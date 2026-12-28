// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setValues replaces the registry cache with the given values.
func setValues(values ...registry.Value) {
	registry.Replace(values)
}

// reset clears the slithub tables this package reads; fixtures do not cover them.
func reset(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, tbl := range []string{"slithub_token_expiry", "slithub_token_record", "slithub_token_use", "slithub_service_account"} {
		_, err := db.GetEngine(t.Context()).Exec("DELETE FROM " + tbl)
		require.NoError(t, err)
	}
	t.Cleanup(func() { registry.Replace(nil) })
}

func inst(key string, v any) registry.Value {
	return registry.Value{ScopeKind: registry.ScopeInstance, Key: key, Value: v}
}

func TestTokenUsableRevoked(t *testing.T) {
	reset(t)
	ctx := t.Context()
	assert.True(t, TokenUsable(ctx, 1))
	require.NoError(t, SaveTokenRecord(ctx, &TokenRecord{TokenID: 1, Description: "d"}))
	assert.True(t, TokenUsable(ctx, 1))
	require.NoError(t, SaveTokenRecord(ctx, &TokenRecord{TokenID: 1, Description: "d", RevokedUnix: timeutil.TimeStampNow(), RevokeReason: RevokeReasonOwner}))
	assert.False(t, TokenUsable(ctx, 1))
	assert.False(t, TokenUsable(ctx, 999999), "missing token fails closed")
}

func TestTokenUsableBlocked(t *testing.T) {
	reset(t)
	ctx := t.Context()
	// personal token 2 created now with a 300-day lifetime
	now := int64(timeutil.TimeStampNow())
	_, err := db.GetEngine(ctx).Exec("UPDATE access_token SET created_unix = ? WHERE id = 2", now)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &TokenExpiry{TokenID: 2, ExpiresUnix: timeutil.TimeStamp(now + 300*secondsPerDay)}))
	assert.True(t, TokenUsable(ctx, 2))
	setValues(inst(registry.KeyTokenMaxLifetimeDays, int64(30)))
	assert.False(t, TokenUsable(ctx, 2), "blocked by the personal cap")
	setValues(inst(registry.KeyTokenMaxLifetimeDays, int64(365)))
	assert.True(t, TokenUsable(ctx, 2), "raising the cap unblocks")

	// the owner of token 2 becomes an organisation-level service account of org 3 with an org cap of 10 days
	var uid int64
	_, err = db.GetEngine(ctx).Table("access_token").Where("id = 2").Cols("uid").Get(&uid)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("INSERT INTO slithub_service_account (user_id, level, org_id, repo_id, created_by, created_unix) VALUES (?, 'org', 3, 0, 1, 1)", uid)
	require.NoError(t, err)
	assert.True(t, TokenUsable(ctx, 2), "no service-account cap")
	setValues(registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyTokenSAMaxLifetimeDays, Value: int64(10)})
	assert.False(t, TokenUsable(ctx, 2), "blocked by the organisation cap")
	assert.Equal(t, int64(10), SACapDays(3))
	assert.Equal(t, int64(0), SACapDays(0))
}

type remoteCtx struct {
	context.Context
	addr string
}

func (r remoteCtx) RemoteAddr() string { return r.addr }

func TestNoteCredentialUse(t *testing.T) {
	reset(t)
	ctx := t.Context()
	count := func() int64 {
		n, err := db.GetEngine(ctx).Where("token_id = 1").Count(new(TokenUse))
		require.NoError(t, err)
		return n
	}
	NoteCredentialUse(map[string]any{}, credentialAccessToken, 1)
	NoteCredentialUse(remoteCtx{ctx, "192.0.2.1:5000"}, "oauth2-grant", 1)
	assert.Zero(t, count(), "plain store and other kinds are skipped")

	NoteCredentialUse(remoteCtx{ctx, "192.0.2.1:5000"}, credentialAccessToken, 1)
	assert.Equal(t, int64(1), count())
	row := &TokenUse{}
	_, err := db.GetEngine(ctx).Where("token_id = 1").Get(row)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1", row.IP)
	// inside the refresh window the time is not rewritten
	_, err = db.GetEngine(ctx).Exec("UPDATE slithub_token_use SET used_unix = 5 WHERE id = ?", row.ID)
	require.NoError(t, err)
	usedAt := func() timeutil.TimeStamp {
		r := &TokenUse{}
		_, err := db.GetEngine(ctx).ID(row.ID).Get(r)
		require.NoError(t, err)
		return r.UsedUnix
	}
	require.NoError(t, noteUse(ctx, 1, "192.0.2.1", 30))
	assert.Equal(t, timeutil.TimeStamp(5), usedAt())
	require.NoError(t, noteUse(ctx, 1, "192.0.2.1", 100))
	assert.Equal(t, timeutil.TimeStamp(100), usedAt())

	// only the newest token.recent_ip_count addresses stay
	setValues(inst(registry.KeyTokenRecentIPCount, int64(2)))
	require.NoError(t, noteUse(ctx, 1, "192.0.2.2", 200))
	require.NoError(t, noteUse(ctx, 1, "192.0.2.3", 300))
	assert.Equal(t, int64(2), count())
	ips, err := RecentIPs(ctx, []int64{1})
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.3", "192.0.2.2"}, ips[1])
}

func TestTokenUsableAuthDisabled(t *testing.T) {
	reset(t)
	ctx := t.Context()
	assert.True(t, TokenUsable(ctx, 1))
	registry.Replace([]registry.Value{inst(registry.KeyTokenAuthDisabled, true)})
	assert.False(t, TokenUsable(ctx, 1), "BR-IAM-05-008 #3")
	registry.Replace(nil)
	assert.True(t, TokenUsable(ctx, 1))
}
