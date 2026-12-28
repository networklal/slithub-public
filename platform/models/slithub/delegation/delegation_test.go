// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package delegation

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantAndConsentRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, SetGrant(ctx, &Grant{ServiceAccountID: 2, OrgID: 3, GrantedBy: 1}))
	g, err := GetGrant(ctx, 2)
	require.NoError(t, err)
	require.NotNil(t, g)
	assert.Equal(t, int64(3), g.OrgID)

	for _, org := range []int64{3, 6, 7} {
		require.NoError(t, SetConsent(ctx, 4, org))
	}
	require.NoError(t, SetConsent(ctx, 4, 3)) // twice is one row
	cs, total, err := ListConsents(ctx, 4, db.ListOptions{Page: 1, PageSize: 2})
	require.NoError(t, err)
	assert.Len(t, cs, 2)
	assert.Equal(t, int64(3), total)

	n, err := DeleteUserRows(ctx, 1) // the granting owner: granted_by cleared
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	g, _ = GetGrant(ctx, 2)
	assert.Equal(t, int64(0), g.GrantedBy)
	_, err = DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	ok, err := HasConsent(ctx, 4, 3)
	require.NoError(t, err)
	assert.False(t, ok)
}
