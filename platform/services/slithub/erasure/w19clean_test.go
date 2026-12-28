// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	erasure_model "gitea.dev/models/slithub/erasure"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// placeholderOf makes the placeholder of a source user in the organisation orgID, with a membership and a reassignment.
func placeholderOf(t *testing.T, orgID int64, host, importType string, sourceID int64) *user_model.User {
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: orgID})
	m, err := slithub_placeholder.NewMapper(t.Context(), org.AsUser(), host, importType, nil)
	require.NoError(t, err)
	id, err := m.UserID(t.Context(), sourceID, fmt.Sprintf("source%d", sourceID))
	require.NoError(t, err)
	row := &slithub_placeholder_model.Placeholder{}
	has, err := db.GetEngine(t.Context()).Where("user_id = ?", id).Get(row)
	require.NoError(t, err)
	require.True(t, has)
	require.NoError(t, db.Insert(t.Context(), &slithub_placeholder_model.Membership{PlaceholderID: row.ID, RepoID: 1, AccessMode: 1}))
	require.NoError(t, db.Insert(t.Context(), &slithub_placeholder_model.Reassignment{PlaceholderID: row.ID, TopOrgID: orgID, SourceHost: host, TargetID: 2, RequestedBy: 1, State: slithub_placeholder_model.StatePending}))
	return reload(t, id)
}

func requestUsers(t *testing.T) []int64 {
	var list []*erasure_model.Request
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&list))
	ids := make([]int64, 0, len(list))
	for _, r := range list {
		assert.Equal(t, erasure_model.KindErase, r.Kind)
		ids = append(ids, r.UserID)
	}
	return ids
}

// TestImportedErasesPlaceholders: an imported erasure also erases the placeholder accounts of that source user, and no
// other (BR-MIG-04-001, NFR-020).
func TestImportedErasesPlaceholders(t *testing.T) {
	admin := prepare(t)
	const source = int64(501)
	a := placeholderOf(t, 3, "src.example.org", "github", source)
	b := placeholderOf(t, 17, "src.example.org/api/v3", "github", source)
	others := []*user_model.User{
		placeholderOf(t, 6, "other.example.org", "github", source),
		placeholderOf(t, 7, "src.example.org", "gitlab", source),
		placeholderOf(t, 3, "src.example.org", "github", source+1),
	}
	issue := importedIssue(t, 1, 900, "", 0)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE issue SET poster_id = ? WHERE id = ?", a.ID, issue.ID)
	require.NoError(t, err)

	opts := SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: "src.example.org", OriginalAuthorID: source}
	sub, err := Submit(t.Context(), admin, opts)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.SubjectImported, sub.SubjectType)
	assert.Equal(t, []int64{a.ID, b.ID, 0}, requestUsers(t))

	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	var list []*erasure_model.Request
	require.NoError(t, db.GetEngine(t.Context()).Find(&list))
	for _, r := range list {
		assert.Equal(t, erasure_model.StateDone, r.State, r.Failure)
	}
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Find(&events))
	for _, u := range []*user_model.User{a, b} {
		unittest.AssertNotExistsBean(t, &user_model.User{ID: u.ID})
		unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Placeholder{UserID: u.ID})
		for _, e := range events {
			assert.NotContains(t, strings.ToLower(fmt.Sprintf("%s|%s|%s|%s", e.ActorName, e.ScopeName, e.Message, e.Metadata)), u.LowerName)
		}
	}
	unittest.AssertCount(t, &slithub_placeholder_model.Membership{}, len(others))
	unittest.AssertCount(t, &slithub_placeholder_model.Reassignment{}, len(others))
	unittest.AssertCount(t, &slithub_placeholder_model.Placeholder{}, len(others))
	n, err := db.GetEngine(t.Context()).Table("issue").Where("id = ?", issue.ID).Count()
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	for _, u := range others {
		assert.Equal(t, u.Name, reload(t, u.ID).Name)
	}

	// an open request of one account is not doubled
	admin = prepare(t)
	a = placeholderOf(t, 3, "src.example.org", "github", source)
	b = placeholderOf(t, 17, "src.example.org", "github", source)
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: a.ID})
	require.NoError(t, err)
	_, err = Submit(t.Context(), admin, opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{a.ID, b.ID, 0}, requestUsers(t))
}

// TestEraseTakesAcceptedPlaceholders: an erasure of a user takes the placeholders that he accepted (K3).
func TestEraseTakesAcceptedPlaceholders(t *testing.T) {
	admin := prepare(t)
	target, deleted, bot := newUser(t, "accept1"), newUser(t, "accept2"), newUser(t, "accept3")
	bot.Type = user_model.UserTypeBot
	require.NoError(t, user_model.UpdateUserCols(t.Context(), bot, "type"))
	accepted := func(u *user_model.User, sourceID int64, state string) int64 {
		p := placeholderOf(t, 3, "src.example.org", "github", sourceID)
		_, err := db.GetEngine(t.Context()).Where("placeholder_id = (SELECT id FROM slithub_placeholder WHERE user_id = ?)", p.ID).
			Cols("target_id", "state").Update(&slithub_placeholder_model.Reassignment{TargetID: u.ID, State: state})
		require.NoError(t, err)
		return p.ID
	}
	completed := accepted(target, 601, slithub_placeholder_model.StateCompleted)
	revoked := accepted(target, 602, slithub_placeholder_model.StateRevoked)
	accepted(target, 603, slithub_placeholder_model.StatePending)
	accepted(target, 604, slithub_placeholder_model.StateRejected)
	accepted(target, 605, slithub_placeholder_model.StateCancelled)
	accepted(deleted, 606, slithub_placeholder_model.StateCompleted)
	accepted(bot, 607, slithub_placeholder_model.StateCompleted)

	sub, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: target.ID})
	require.NoError(t, err)
	assert.Equal(t, target.ID, sub.UserID)
	assert.Equal(t, []int64{completed, revoked, target.ID}, requestUsers(t))

	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(erasure_model.Request))
	require.NoError(t, err)
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "delete", UserID: deleted.ID})
	require.NoError(t, err)
	unittest.AssertCount(t, &erasure_model.Request{}, 1)
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: bot.ID})
	require.NoError(t, err)
	unittest.AssertCount(t, &erasure_model.Request{}, 2)
}

// TestSubmitLockOrder: an erasure with placeholders takes every account row before the head of the audit chain, so a
// change of the person that holds his row and then records an event does not deadlock with it (X17f 2, A-224).
func TestSubmitLockOrder(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("SQLite has one writer")
	}
	admin := prepare(t)
	target := newUser(t, "order1")
	p := placeholderOf(t, 3, "src.example.org", "github", 701)
	_, err := db.GetEngine(t.Context()).Where("placeholder_id = (SELECT id FROM slithub_placeholder WHERE user_id = ?)", p.ID).
		Cols("target_id", "state").Update(&slithub_placeholder_model.Reassignment{TargetID: target.ID, State: slithub_placeholder_model.StateCompleted})
	require.NoError(t, err)

	held := make(chan struct{})
	change := adminflagtest.Go(func() error {
		return db.WithTx(t.Context(), func(ctx context.Context) error {
			if err := slithub_adminmode_model.LockUser(ctx, target.ID); err != nil {
				return err
			}
			close(held)
			time.Sleep(time.Second) // the submit runs up to this row
			return slithub_audit.RecordTx(ctx, admin, ActionSubmit, audit.ScopeSystem(), nil, nil)
		})
	})
	adminflagtest.Wait(t, held, "the row lock")
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: target.ID})
	require.NoError(t, err)
	require.NoError(t, adminflagtest.Wait(t, change, "the change of the account"))
}
