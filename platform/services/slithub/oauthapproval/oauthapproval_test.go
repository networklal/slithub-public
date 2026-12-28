// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapproval

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: org3 (owner user2, members user4 and user28), app 1 of user1, app 2 of user2; user1 is a site administrator.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(slithub_oauthapproval_model.Approval), new(slithub_oauthapproval_model.Request), new(slithub_setting_model.Setting), new(audit_model.Event)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil); grouptree.Replace(nil, nil, nil) })
}

func u(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func grant(t *testing.T, userID, appID int64) {
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (?, ?, 1, '', 1, 1)", userID, appID)
	require.NoError(t, err)
}

func events(t *testing.T, a audit_model.Action) []*audit_model.Event {
	evs, _, err := audit_model.FindEvents(t.Context(), &audit_model.EventSearchOptions{Action: a})
	require.NoError(t, err)
	return evs
}

func TestDecideRequiresOwner(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	grant(t, 2, 2)
	assert.ErrorIs(t, Decide(ctx, u(t, 4), org, 2, DecisionApprove), util.ErrNotExist, "a member")
	_, err := Queue(ctx, u(t, 4), org)
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.ErrorIs(t, Decide(ctx, u(t, 2), org, 2, "maybe"), util.ErrUnprocessableContent)
	assert.ErrorIs(t, Decide(ctx, u(t, 2), org, 9999, DecisionApprove), util.ErrNotExist)
	assert.ErrorIs(t, Decide(ctx, u(t, 2), org, 2, DecisionRevoke), util.ErrAlreadyExist, "pending cannot be revoked")
	require.NoError(t, Decide(ctx, u(t, 2), org, 2, DecisionApprove))
	assert.ErrorIs(t, Decide(ctx, u(t, 2), org, 2, DecisionDeny), util.ErrAlreadyExist, "use revoke")
	require.NoError(t, Decide(ctx, u(t, 2), org, 2, DecisionRevoke))
	a, err := slithub_oauthapproval_model.GetApproval(ctx, 3, 2)
	require.NoError(t, err)
	assert.Equal(t, slithub_oauthapproval_model.StateDenied, a.State)
	require.NoError(t, Decide(ctx, u(t, 1), org, 2, DecisionApprove), "a site administrator")
}

func TestRequestRequiresMember(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	_, err := RequestApproval(ctx, u(t, 5), org, 2, "x")
	assert.ErrorIs(t, err, util.ErrNotExist, "not a member")
	_, err = RequestApproval(ctx, u(t, 4), org, 2, "x")
	assert.ErrorIs(t, err, util.ErrNotExist, "no own grant")
	grant(t, 4, 2)
	_, err = RequestApproval(ctx, u(t, 4), org, 2, string(make([]byte, maxReasonLen+1)))
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	auto, err := RequestApproval(ctx, u(t, 4), org, 2, "need ci")
	require.NoError(t, err)
	assert.False(t, auto)
	q, err := Queue(ctx, u(t, 2), org)
	require.NoError(t, err)
	require.Len(t, q, 1)
	require.Len(t, q[0].Requests, 1)
	assert.Equal(t, "user4", q[0].Requests[0].Requester)
	require.NoError(t, Decide(ctx, u(t, 2), org, 2, DecisionApprove))
	q, err = Queue(ctx, u(t, 2), org)
	require.NoError(t, err)
	assert.Empty(t, q[0].Requests, "D1: requests deleted at the decision")
	_, err = RequestApproval(ctx, u(t, 4), org, 2, "again")
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
}

func TestRequestApprovalSameAnswerUnknownAndUnauthorised(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	member := u(t, 4)
	const want = "oauth: rule oauth_app_request: you have not authorised this application"
	for _, appID := range []int64{99999, 2} {
		auto, err := RequestApproval(ctx, member, org, appID, "synthetic request")
		require.True(t, IsNotExist(err))
		assert.EqualError(t, err, want)
		assert.False(t, auto)
	}
	_, err := RequestApproval(ctx, u(t, 5), org, 2, "synthetic request")
	assert.Equal(t, util.ErrNotExist, err, "non-members still get the plain not-found error")
}

func TestAutoApprove(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.ErrorIs(t, SetApprovalPolicy(ctx, u(t, 2), true), util.ErrPermissionDenied)
	require.NoError(t, SetApprovalPolicy(ctx, u(t, 1), true))
	assert.True(t, AutoApprove())
	grant(t, 4, 2)
	auto, err := RequestApproval(ctx, u(t, 4), u(t, 3), 2, "auto")
	require.NoError(t, err)
	assert.True(t, auto)
	a, err := slithub_oauthapproval_model.GetApproval(ctx, 3, 2)
	require.NoError(t, err)
	assert.Equal(t, slithub_oauthapproval_model.StateApproved, a.State)
	assert.Zero(t, a.DecidedBy)
	require.Len(t, events(t, ActionAppAutoApprove), 1)
	require.NoError(t, SetApprovalPolicy(ctx, u(t, 1), false))
	assert.Len(t, events(t, ActionApprovalPolicyUpdate), 2)
}

func TestEventsBeforeAfter(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	require.NoError(t, SetRestriction(ctx, u(t, 2), org, true))
	assert.True(t, tokenscope.Restricts(3))
	grant(t, 2, 2)
	grant(t, 4, 1)
	require.NoError(t, Decide(ctx, u(t, 2), org, 2, DecisionApprove))
	require.NoError(t, Decide(ctx, u(t, 2), org, 1, DecisionDeny))
	require.NoError(t, Decide(ctx, u(t, 2), org, 2, DecisionRevoke))
	for _, a := range []audit_model.Action{ActionRestrictionUpdate, ActionAppApprove, ActionAppDeny, ActionAppRevoke} {
		evs := events(t, a)
		require.Len(t, evs, 1, string(a))
		assert.Contains(t, evs[0].Metadata, `"before"`, string(a))
		assert.Contains(t, evs[0].Metadata, `"after"`, string(a))
		assert.EqualValues(t, 3, evs[0].ScopeID, string(a))
	}
}

func TestBeforeValuesReadInTransaction(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org, owner, admin := u(t, 3), u(t, 2), u(t, 1)
	for _, c := range []struct {
		scope  registry.Scope
		key    string
		field  string
		action audit_model.Action
		setOff func() error
	}{
		{slithub_setting.ScopeOfOrg(org), registry.KeyOAuthAppsRestricted, "restricted", ActionRestrictionUpdate,
			func() error { return SetRestriction(ctx, owner, org, false) }},
		{slithub_setting.ScopeInstance(), registry.KeyOAuthAppsAutoApprove, "auto_approve", ActionApprovalPolicyUpdate,
			func() error { return SetApprovalPolicy(ctx, admin, false) }},
	} {
		t.Run(c.key, func(t *testing.T) {
			require.NoError(t, slithub_setting_model.Upsert(ctx, &slithub_setting_model.Setting{
				ScopeKind: string(c.scope.Kind), ScopeID: c.scope.ID, SettingKey: c.key, Value: "true",
			}))
			t.Cleanup(func() {
				assert.NoError(t, slithub_setting_model.Delete(ctx, c.scope.Kind, c.scope.ID, c.key))
				assert.NoError(t, slithub_setting_model.Load(ctx))
			})
			require.False(t, registry.Bool(c.key, c.scope), "the stored value has not been loaded")
			require.NoError(t, c.setOff())
			evs := events(t, c.action)
			require.Len(t, evs, 1)
			var metadata struct {
				Before map[string]bool `json:"before"`
				After  map[string]bool `json:"after"`
			}
			require.NoError(t, json.Unmarshal([]byte(evs[0].Metadata), &metadata))
			assert.Equal(t, map[string]bool{c.field: true}, metadata.Before)
			assert.Equal(t, map[string]bool{c.field: false}, metadata.After)
		})
	}
}

func TestSetRestrictionInherited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, SetRestriction(ctx, u(t, 2), u(t, 3), true))
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3}}, map[int64]string{3: "org3"}, nil)
	own, inherited, by := RestrictionState(ctx, u(t, 6))
	assert.False(t, own)
	assert.True(t, inherited)
	assert.Equal(t, "org3", by)
	err := SetRestriction(ctx, u(t, 1), u(t, 6), false)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "oauth_restriction_inherited")
	require.NoError(t, SetRestriction(ctx, u(t, 1), u(t, 6), true), "a lower level may tighten")
}

// An owner cannot decide, nor read the row of, an application that no member of the organisation used (A-19).
func TestDecideOutsideQueueNotExist(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	assert.ErrorIs(t, Decide(ctx, u(t, 2), org, 1, DecisionApprove), util.ErrNotExist, "app 1 of user1, no member grant")
	_, err := Entry(ctx, org, 1)
	assert.ErrorIs(t, err, util.ErrNotExist)
	a, err := slithub_oauthapproval_model.GetApproval(ctx, 3, 1)
	require.NoError(t, err)
	assert.Nil(t, a, "no row written")
	assert.Empty(t, events(t, ActionAppApprove))
	grant(t, 4, 1)
	require.NoError(t, Decide(ctx, u(t, 2), org, 1, DecisionApprove), "in the queue through a member grant")
}

func TestOwnApplications(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := u(t, 3)
	for _, a := range []*auth_model.OAuth2Application{{ID: 11, UID: 2, Name: "Alpha", ClientID: "x16g-alpha"}, {ID: 12, UID: 2, Name: "Xray", ClientID: "x16g-xray"}} {
		_, err := db.GetEngine(ctx).Insert(a)
		require.NoError(t, err)
	}
	grant(t, 4, 11) // D = user4: A = Alpha (approved), B = app 1 (denied), C = app 2 (no row, own request)
	grant(t, 4, 1)
	grant(t, 4, 2)
	grant(t, 28, 12) // E = user28: X
	grant(t, 28, 11)
	require.NoError(t, slithub_oauthapproval_model.SetState(ctx, 3, 11, slithub_oauthapproval_model.StateApproved, 2))
	require.NoError(t, slithub_oauthapproval_model.SetState(ctx, 3, 1, slithub_oauthapproval_model.StateDenied, 2))
	require.NoError(t, slithub_oauthapproval_model.UpsertRequest(ctx, 3, 2, 4, "d"))
	require.NoError(t, slithub_oauthapproval_model.UpsertRequest(ctx, 3, 11, 28, "e"))
	require.NoError(t, slithub_oauthapproval_model.UpsertRequest(ctx, 3, 12, 28, "e"))

	got, err := OwnApplications(ctx, u(t, 4), org)
	require.NoError(t, err)
	require.Len(t, got, 3, "X is not listed: D never authorised it")
	assert.Equal(t, []*OwnApplication{
		{AppID: 11, Name: "Alpha", State: slithub_oauthapproval_model.StateApproved},
		{AppID: 1, Name: "Test", State: slithub_oauthapproval_model.StateDenied},
		{AppID: 2, Name: "Test native app", State: slithub_oauthapproval_model.StatePending, Waiting: true},
	}, got, "E's request on Alpha does not make it waiting for D")

	ids, err := slithub_oauthapproval_model.OwnRequestAppIDs(ctx, 3, 28)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{11, 12}, ids)
	ids, err = slithub_oauthapproval_model.OwnRequestAppIDs(ctx, 3, 4)
	require.NoError(t, err)
	assert.Equal(t, []int64{2}, ids)

	_, err = OwnApplications(ctx, u(t, 5), org)
	assert.ErrorIs(t, err, util.ErrNotExist, "not a member")
	assert.ErrorIs(t, err, ErrNotMember)
	_, err = OwnApplications(ctx, u(t, 4), u(t, 2))
	assert.ErrorIs(t, err, util.ErrNotExist, "a user organisation")
	assert.NotErrorIs(t, err, ErrNotMember)
}
