// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package recovery

import (
	"context"
	"errors"
	"testing"

	"gitea.dev/models/db"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodesHashedSingleUse(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	codes := []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"}
	require.NoError(t, ReplaceCodes(ctx, 2, codes))
	var rows []*Code
	require.NoError(t, db.GetEngine(ctx).Where("user_id = ?", 2).Find(&rows))
	require.Len(t, rows, 2)
	for _, r := range rows {
		for _, c := range codes {
			assert.NotEqual(t, c, r.Hash)
			assert.NotEqual(t, c, r.Salt)
			assert.NotEqual(t, c, r.Algo)
		}
	}
	ok, err := UseCode(ctx, 2, codes[0])
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = UseCode(ctx, 2, codes[0])
	require.NoError(t, err)
	assert.False(t, ok, "second use refused")
	ok, err = UseCode(ctx, 3, codes[1])
	require.NoError(t, err)
	assert.False(t, ok, "another user's code")
	n, err := CountUnused(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.True(t, errors.Is(ErrSetupPassword, util.ErrInvalidArgument))
}

func TestGenerateReplaces(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, ReplaceCodes(ctx, 2, []string{"cccccccccccccccc"}))
	require.NoError(t, ReplaceCodes(ctx, 2, []string{"dddddddddddddddd"}))
	ok, err := UseCode(ctx, 2, "cccccccccccccccc")
	require.NoError(t, err)
	assert.False(t, ok, "earlier set ended")
	ok, err = UseCode(ctx, 2, "dddddddddddddddd")
	require.NoError(t, err)
	assert.True(t, ok)

	n, err := DeleteUserRows(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestReplaceCodesContendsOnUserLock(t *testing.T) {
	if !setting.Database.Type.IsPostgreSQL() {
		t.Skip("PostgreSQL row-lock check; SQLite serializes writers at transaction begin")
	}
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const userID = 2
	require.NoError(t, InsertSetup(ctx, &Setup{Shortcode: "acme", UserID: userID}))
	first := []string{"fixture-first-one", "fixture-first-two"}
	second := []string{"fixture-second-one", "fixture-second-two"}

	require.NoError(t, db.WithTx(ctx, func(firstCtx context.Context) error {
		if err := slithub_adminmode_model.LockUser(firstCtx, userID); err != nil {
			return err
		}
		// Start a distinct transaction while the first owns the lock and the code set is empty.
		err := db.WithTx(ctx, func(secondCtx context.Context) error {
			if _, err := db.GetEngine(secondCtx).Exec("SET LOCAL lock_timeout = '500ms'"); err != nil {
				return err
			}
			return ReplaceCodes(secondCtx, userID, second)
		})
		var lockErr *pq.Error
		require.True(t, errors.As(err, &lockErr), "expected a PostgreSQL row-lock error")
		require.Equal(t, pq.ErrorCode("55P03"), lockErr.Code)
		count, err := CountUnused(firstCtx, userID)
		require.NoError(t, err)
		require.Zero(t, count)
		return ReplaceCodes(firstCtx, userID, first)
	}))

	require.NoError(t, ReplaceCodes(ctx, userID, second))
	count, err := CountUnused(ctx, userID)
	require.NoError(t, err)
	require.EqualValues(t, len(second), count)
	for _, value := range first {
		used, err := UseCode(ctx, userID, value)
		require.NoError(t, err)
		require.False(t, used, "superseded generation")
	}
	for _, value := range second {
		used, err := UseCode(ctx, userID, value)
		require.NoError(t, err)
		require.True(t, used, "final generation")
	}
}

func TestReplaceCodesRollsBackWithOuterTransaction(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const userID = 2
	require.NoError(t, InsertSetup(ctx, &Setup{Shortcode: "acme", UserID: userID}))
	const original, replacement = "fixture-original", "fixture-replacement"
	require.NoError(t, ReplaceCodes(ctx, userID, []string{original}))

	stop := errors.New("synthetic outer transaction failure")
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := ReplaceCodes(ctx, userID, []string{replacement}); err != nil {
			return err
		}
		return stop
	})
	require.ErrorIs(t, err, stop)
	used, err := UseCode(ctx, userID, replacement)
	require.NoError(t, err)
	require.False(t, used, "rolled-back generation")
	used, err = UseCode(ctx, userID, original)
	require.NoError(t, err)
	require.True(t, used, "original generation survived")
	used, err = UseCode(ctx, userID, original)
	require.NoError(t, err)
	require.False(t, used, "second use refused")
}

func TestShortcodeImmutable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, InsertSetup(ctx, &Setup{Shortcode: "acme", UserID: 2}))
	assert.True(t, IsSetupUser(ctx, 2))
	assert.False(t, IsSetupUser(ctx, 3))
	assert.False(t, IsSetupUser(ctx, 0))
	require.NoError(t, ReplaceCodes(ctx, 2, []string{"eeeeeeeeeeeeeeee"}))
	require.NoError(t, SetDisabledSources(ctx, []int64{4, 5}))
	s, err := GetSetup(ctx)
	require.NoError(t, err)
	assert.Equal(t, "acme", s.Shortcode, "no write changes the shortcode")
	assert.Equal(t, []int64{4, 5}, s.DisabledSourceIDs())
	assert.NotZero(t, s.CodesCreatedUnix)
	require.NoError(t, SetDisabledSources(ctx, nil))
	s, err = GetSetup(ctx)
	require.NoError(t, err)
	assert.Empty(t, s.DisabledSourceIDs())

	_, err = DeleteUserRows(ctx, 2)
	require.NoError(t, err)
	assert.False(t, IsSetupUser(ctx, 2), "a deleted account is no longer the setup account")
	s, err = GetSetup(ctx)
	require.NoError(t, err)
	assert.Equal(t, "acme", s.Shortcode)
}

func TestShortcodePadding(t *testing.T) {
	assert.Equal(t, "giteagit", DeriveShortcode("Gitea: Git with a cup of tea"))
	assert.Equal(t, "a00", DeriveShortcode("A!"))
	assert.Equal(t, "x10", DeriveShortcode("x-1"))
	assert.True(t, ValidShortcode("Acme"))
	assert.False(t, ValidShortcode("ab"))
	assert.False(t, ValidShortcode("toolongname"))
	assert.False(t, ValidShortcode("a-b-c"))
}
