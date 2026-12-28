// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapproval_test

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/oauthapproval"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(oauthapproval.Approval), new(oauthapproval.Request)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
}

func TestApprovalStates(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	a, err := oauthapproval.GetApproval(ctx, 3, 1)
	require.NoError(t, err)
	assert.Nil(t, a, "pending: no row")
	require.NoError(t, oauthapproval.SetState(ctx, 3, 1, oauthapproval.StateApproved, 2))
	require.NoError(t, oauthapproval.SetState(ctx, 3, 1, oauthapproval.StateDenied, 2)) // update by the unique key
	a, err = oauthapproval.GetApproval(ctx, 3, 1)
	require.NoError(t, err)
	assert.Equal(t, oauthapproval.StateDenied, a.State)
	ok, missing, err := oauthapproval.ApprovedAll(ctx, []int64{3, 35}, 1)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.EqualValues(t, 3, missing)
	require.NoError(t, oauthapproval.SetState(ctx, 3, 1, oauthapproval.StateApproved, 0))
	ok, missing, err = oauthapproval.ApprovedAll(ctx, []int64{3, 35}, 1)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.EqualValues(t, 35, missing)
	require.NoError(t, oauthapproval.SetState(ctx, 35, 1, oauthapproval.StateApproved, 0))
	ok, _, err = oauthapproval.ApprovedAll(ctx, []int64{3, 35}, 1)
	require.NoError(t, err)
	assert.True(t, ok)
	require.NoError(t, oauthapproval.DeleteByApp(ctx, 1))
	a, err = oauthapproval.GetApproval(ctx, 3, 1)
	require.NoError(t, err)
	assert.Nil(t, a)
}

// fixtures: org3 has members user2, user4 and user28; grant 1 is user1 on app 1 (not a member of org3).
func TestQueueListsMemberGrants(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (2, 2, 1, '', 1, 1), (4, 2, 1, '', 1, 1)")
	require.NoError(t, err)
	require.NoError(t, oauthapproval.UpsertRequest(ctx, 3, 2, 4, "first"))
	require.NoError(t, oauthapproval.UpsertRequest(ctx, 3, 2, 4, "need ci")) // D2: replaced
	rows, err := oauthapproval.Queue(ctx, 3)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	r := rows[0]
	assert.EqualValues(t, 2, r.AppID)
	assert.EqualValues(t, 2, r.AppUID)
	assert.EqualValues(t, 2, r.Members, "a count of members, no names")
	assert.Equal(t, oauthapproval.StatePending, r.State)
	require.Len(t, r.Requests, 1)
	assert.EqualValues(t, 4, r.Requests[0].RequesterID)
	assert.Equal(t, "need ci", r.Requests[0].Reason)
	n, err := oauthapproval.DeleteRequests(ctx, 3, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	require.NoError(t, oauthapproval.UpsertRequest(ctx, 3, 2, 4, "again"))
	n, err = oauthapproval.DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	require.NoError(t, oauthapproval.SetState(ctx, 3, 2, oauthapproval.StateApproved, 2))
	require.NoError(t, oauthapproval.DeleteByOrg(ctx, 3))
	a, err := oauthapproval.GetApproval(ctx, 3, 2)
	require.NoError(t, err)
	assert.Nil(t, a)
}

// TestOrgOwnedAppPasses: an application of the organisation itself appears in its queue with the organisation as owner
// (the rule admits it without a decision, models/slithub/tokenscope TestRestrictionCascadesToSubgroups).
func TestOrgOwnedAppPasses(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	app := &auth_model.OAuth2Application{UID: 3, Name: "org3-app", ClientID: "s42-org3-app", ConfidentialClient: true}
	require.NoError(t, db.Insert(ctx, app))
	_, err := db.GetEngine(ctx).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (2, ?, 1, '', 1, 1)", app.ID)
	require.NoError(t, err)
	rows, err := oauthapproval.Queue(ctx, 3)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.EqualValues(t, 3, rows[0].AppUID)
}
