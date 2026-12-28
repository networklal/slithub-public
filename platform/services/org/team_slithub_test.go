// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org_test // adminflagtest imports this package

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_ssoadmin "gitea.dev/services/slithub/ssoadmin"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orgRows reads what a membership can change in the organisation.
func orgRows(t *testing.T, orgID int64) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, q := range []struct {
		name, where string
		rows        any
	}{
		{"organisation", "id = ?", new([]*user_model.User)},
		{"teams", "org_id = ?", new([]*organization.Team)},
		{"team members", "org_id = ?", new([]*organization.TeamUser)},
		{"members", "org_id = ?", new([]*organization.OrgUser)},
		{"removal records", "owner_id = ?", new([]*slithub_ssoenforce_model.Removal)},
	} {
		require.NoError(t, db.GetEngine(t.Context()).Where(q.where, orgID).Asc("id").Find(q.rows), q.name)
		out[q.name] = q.rows
	}
	return out
}

// TestAddTeamMemberWatchInTransaction (X17f 4.4): inside a transaction the automatic watches are written with the
// membership, also the ones of teams that a rejoin restores; outside one they come later, as before. A lost member
// event ends the call inside a transaction before the rejoin, and changes nothing else outside one.
func TestAddTeamMemberWatchInTransaction(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.AutoWatchNewRepos, true)()
	// team 2 of org3 has repository 3; team 7, which a rejoin restores, has repository 32
	start := func(t *testing.T) (*organization.Team, *user_model.User) {
		adminflagtest.Reset(t)
		ctx := t.Context()
		team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 2})
		u := adminflagtest.Account(t, "watcher", false)
		require.NoError(t, slithub_ssoenforce_model.InsertRemoval(ctx, team.OrgID, u.ID, []int64{7}, 2))
		t.Cleanup(func() {
			_, err := slithub_ssoenforce_model.TakeRemoval(context.WithoutCancel(ctx), team.OrgID, u.ID)
			assert.NoError(t, err)
		})
		return team, u
	}
	watched := func(ctx context.Context, u *user_model.User) (ids []int64, err error) {
		err = db.GetEngine(ctx).Table(new(repo_model.Watch)).Where("user_id = ?", u.ID).Asc("repo_id").Cols("repo_id").Find(&ids)
		return ids, err
	}
	both := []int64{3, 32}

	t.Run("rollback", func(t *testing.T) {
		team, u := start(t)
		before := adminflagtest.Read(t, u.ID)
		var inside []int64
		stop := errors.New("x17f stop")
		err := db.WithTx(t.Context(), func(ctx context.Context) error {
			if err := org_service.AddTeamMember(ctx, team, u); err != nil {
				return err
			}
			var err error
			if inside, err = watched(ctx, u); err != nil {
				return err
			}
			return stop
		})
		require.ErrorIs(t, err, stop)
		assert.Equal(t, both, inside, "the watches are written in the transaction")
		time.Sleep(2 * time.Second) // a write outside the transaction would come late
		adminflagtest.Unchanged(t, u.ID, before, "a rollback")
	})

	t.Run("commit", func(t *testing.T) {
		team, u := start(t)
		require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error { return org_service.AddTeamMember(ctx, team, u) }))
		ids, err := watched(t.Context(), u)
		require.NoError(t, err)
		assert.Equal(t, both, ids)
	})

	t.Run("no transaction", func(t *testing.T) {
		team, u := start(t)
		require.NoError(t, org_service.AddTeamMember(t.Context(), team, u))
		require.Eventually(t, func() bool {
			ids, err := watched(t.Context(), u)
			return err == nil && assert.ObjectsAreEqual(both, ids)
		}, adminflagtest.Bound, 50*time.Millisecond)
	})

	for name, ignore := range map[string]bool{"the caller returns the error": false, "the caller ignores the error": true} {
		t.Run("a lost event in a transaction, "+name, func(t *testing.T) {
			team, u := start(t)
			before, org, all := adminflagtest.Read(t, u.ID), orgRows(t, team.OrgID), adminflagtest.AllEvents(t)
			adminflagtest.RefuseEvent(t, audit_model.OrganizationTeamMemberAdd, "/"+team.Name+".")
			var got error
			_ = db.WithTx(t.Context(), func(ctx context.Context) error { // its result is the one of the caller, got is judged
				if got = org_service.AddTeamMember(ctx, team, u); ignore {
					return nil
				}
				return got
			})
			assert.Error(t, got, "a membership without its event reports success")
			time.Sleep(2 * time.Second) // a write outside the transaction would come late
			adminflagtest.Unchanged(t, u.ID, before, "a lost membership")
			for name, now := range orgRows(t, team.OrgID) {
				assert.True(t, reflect.DeepEqual(org[name], now), "a lost membership changed: %s", name)
			}
			assert.True(t, reflect.DeepEqual(all, adminflagtest.AllEvents(t)), "a lost membership left an event")
		})
	}

	isMember := func(t *testing.T, team *organization.Team, teamID int64, u *user_model.User) bool {
		t.Helper()
		ok, err := organization.IsTeamMember(t.Context(), team.OrgID, teamID, u.ID)
		require.NoError(t, err)
		return ok
	}
	watches := func(t *testing.T, u *user_model.User, want []int64) {
		t.Helper()
		require.Eventually(t, func() bool {
			ids, err := watched(t.Context(), u)
			return err == nil && assert.ObjectsAreEqual(want, ids)
		}, adminflagtest.Bound, 50*time.Millisecond)
	}

	t.Run("a lost event without a transaction", func(t *testing.T) {
		team, u := start(t)
		all := adminflagtest.AllEvents(t)
		adminflagtest.RefuseEvent(t, audit_model.OrganizationTeamMemberAdd, "/"+team.Name+".")
		require.NoError(t, org_service.AddTeamMember(t.Context(), team, u))
		watches(t, u, both)
		assert.True(t, isMember(t, team, team.ID, u), "the joined team")
		assert.True(t, isMember(t, team, 7, u), "the restored team")
		unittest.AssertNotExistsBean(t, &slithub_ssoenforce_model.Removal{OwnerID: team.OrgID, UserID: u.ID})
		added := adminflagtest.EventsOf(t, audit_model.OrganizationTeamMemberAdd)
		require.Len(t, added, 1, "only the event of the joined team is missing")
		assert.True(t, strings.HasSuffix(added[0].Message, "/test_team."), added[0].Message)
		assert.Len(t, adminflagtest.EventsOf(t, slithub_ssoadmin.ActionSSOMemberRestore), 1)
		assert.Len(t, adminflagtest.AllEvents(t), len(all)+2)
	})

	t.Run("no audit chain, no transaction and no recorded removal", func(t *testing.T) {
		team, u := start(t)
		_, err := slithub_ssoenforce_model.TakeRemoval(t.Context(), team.OrgID, u.ID)
		require.NoError(t, err)
		all := adminflagtest.AllEvents(t)
		repair := adminflagtest.BreakAudit(t)
		err = org_service.AddTeamMember(t.Context(), team, u)
		repair()
		require.NoError(t, err)
		watches(t, u, []int64{3})
		assert.True(t, isMember(t, team, team.ID, u), "the joined team")
		assert.False(t, isMember(t, team, 7, u), "a team that nothing restores")
		assert.Len(t, adminflagtest.AllEvents(t), len(all))
	})

	t.Run("no audit chain and no transaction, with a recorded removal", func(t *testing.T) {
		team, u := start(t)
		org, all := orgRows(t, team.OrgID), adminflagtest.AllEvents(t)
		other := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 7})
		repair := adminflagtest.BreakAudit(t)
		err := org_service.AddTeamMember(t.Context(), team, u)
		repair()
		assert.Error(t, err, "the error of the rejoin")
		assert.True(t, isMember(t, team, team.ID, u), "the new membership stays")
		assert.False(t, isMember(t, team, 7, u), "the rejoin is rolled back")
		assert.True(t, reflect.DeepEqual(org["removal records"], orgRows(t, team.OrgID)["removal records"]), "the removal record changed")
		assert.Equal(t, other.NumMembers, unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 7}).NumMembers)
		ids, err := watched(t.Context(), u)
		require.NoError(t, err)
		assert.Empty(t, ids)
		assert.Len(t, adminflagtest.AllEvents(t), len(all))
	})
}
