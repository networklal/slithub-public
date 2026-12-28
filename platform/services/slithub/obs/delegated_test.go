// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs // slithub: BR-GOV-02-008

import (
	"testing"

	"gitea.dev/models/db"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/modules/json"
	"gitea.dev/modules/private"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrustDelegateResult(t *testing.T) {
	prepare(t)
	require.NoError(t, db.Insert(t.Context(), &slithub_delegation_model.Grant{ServiceAccountID: 5, OrgID: 3, GrantedBy: 1, CreatedUnix: 1}))
	good := auditmeta.Delegate{ID: 5, MemberID: 2, OrgID: 3}
	trust := func(d auditmeta.Delegate) bool {
		b, err := json.Marshal(d)
		require.NoError(t, err)
		return TrustDelegate(reqctx.NewRequestContextForTest(t), &private.HookOptions{UserID: 2, SlithubDelegate: string(b)})
	}
	assert.True(t, trust(good))
	other, noGrant, otherOrg := good, good, good
	other.MemberID, noGrant.ID, otherOrg.OrgID = 4, 999, 6
	for name, d := range map[string]auditmeta.Delegate{"member is not the pusher": other, "no grant": noGrant, "another organisation": otherOrg} {
		assert.False(t, trust(d), name)
	}
	assert.False(t, TrustDelegate(t.Context(), &private.HookOptions{UserID: 2, SlithubDelegate: "{not json"}))
	assert.True(t, TrustDelegate(t.Context(), &private.HookOptions{UserID: 2}), "no entry")
}
