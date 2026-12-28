// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) *user_model.User {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_audit_model.Redaction), new(erasure_model.Request), new(erasure_model.ErasedEmail)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
}

func newUser(t *testing.T, name string) *user_model.User {
	// secret-scan:fixture
	u := &user_model.User{Name: name, Email: name + "@example.com", Passwd: "Password1!x", IsActive: true}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	return u
}

func reload(t *testing.T, id int64) *user_model.User {
	u, err := user_model.GetUserByID(t.Context(), id)
	require.NoError(t, err)
	return u
}

func lastEvent(t *testing.T, action audit_model.Action) map[string]any {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, action)
	md := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
	return md
}

func requests(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Count(new(erasure_model.Request))
	require.NoError(t, err)
	return n
}

func TestReplaceToken(t *testing.T) {
	assert.Equal(t, "P owns P/r1 and devx", replaceToken("dev owns dev/r1 and devx", "dev", "P"))
	assert.Equal(t, "mail P!", replaceToken("mail A@b.c!", "a@B.c", "P"))
	assert.Equal(t, "x.dev", replaceToken("x.dev", "dev", "P"))
}

func TestSubmitRefusals(t *testing.T) {
	admin := prepare(t)
	plain := newUser(t, "plain1")
	owner := newUser(t, "owner1")
	t.Cleanup(test.MockVariableValue(&setting.Admin.DisableRegularOrgCreation, false))
	owner.AllowCreateOrganization = true
	require.NoError(t, user_model.UpdateUserCols(t.Context(), owner, "allow_create_organization"))
	require.NoError(t, organization.CreateOrganization(t.Context(), &organization.Organization{Name: "soleorg1"}, owner))
	repoOwner := newUser(t, "repoowner1")
	require.NoError(t, db.Insert(t.Context(), &repo_model.Repository{OwnerID: repoOwner.ID, OwnerName: repoOwner.Name, Name: "r1", LowerName: "r1"}))

	cases := []struct {
		opts   SubmitOptions
		status int
		rule   string
	}{
		{SubmitOptions{Kind: "delete", UserID: admin.ID}, http.StatusUnprocessableEntity, "rule self:"},
		{SubmitOptions{Kind: "delete", UserID: -1}, http.StatusUnprocessableEntity, "rule system:"},
		{SubmitOptions{Kind: "delete", UserID: -2}, http.StatusUnprocessableEntity, "rule system:"},
		{SubmitOptions{Kind: "delete", UserID: 3}, http.StatusUnprocessableEntity, "rule organisation:"}, // user3 is an organisation
		{SubmitOptions{Kind: "delete", UserID: repoOwner.ID}, http.StatusUnprocessableEntity, "rule owns_repos:"},
		{SubmitOptions{Kind: "delete", UserID: owner.ID}, http.StatusUnprocessableEntity, "rule sole_owner:"},
		{SubmitOptions{Kind: "delete", UserID: 99999}, http.StatusNotFound, "user not found"},
		{SubmitOptions{Kind: "delete"}, http.StatusUnprocessableEntity, "rule subject:"},
		{SubmitOptions{Kind: "delete", Imported: true, ServiceType: "github", OriginalHost: "h", OriginalAuthorID: 5}, http.StatusUnprocessableEntity, "rule kind:"},
		{SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: "h", OriginalAuthorID: 0}, http.StatusUnprocessableEntity, "rule subject:"},
		{SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: "h", OriginalAuthorID: -1}, http.StatusUnprocessableEntity, "rule subject:"},
	}
	for _, c := range cases {
		_, err := Submit(t.Context(), admin, c.opts)
		require.Error(t, err, c.rule)
		assert.True(t, IsRefusal(err), c.rule)
		assert.Equal(t, c.status, RefusalStatus(err), c.rule)
		assert.True(t, strings.HasPrefix(err.Error(), c.rule), err.Error())
	}
	assert.EqualValues(t, 0, requests(t))
	assert.False(t, reload(t, owner.ID).ProhibitLogin)

	_, err := Submit(t.Context(), plain, SubmitOptions{Kind: "delete", UserID: owner.ID})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	// through SubmitDelete checks 7 to 10 give the bare upstream type
	err = SubmitDelete(t.Context(), admin, owner, false)
	assert.True(t, organization.IsErrUserHasOrgs(err))
	err = SubmitDelete(t.Context(), admin, repoOwner, false)
	assert.True(t, repo_model.IsErrUserOwnRepos(err))

	// an open request refuses a second one
	r, err := Submit(t.Context(), admin, SubmitOptions{Kind: "delete", UserID: plain.ID})
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StatePending, r.State)
	assert.True(t, reload(t, plain.ID).ProhibitLogin)
	md := lastEvent(t, ActionSubmit)
	assert.Equal(t, false, md["before"].(map[string]any)["prohibit_login"])
	assert.Equal(t, "pending", md["after"].(map[string]any)["state"])
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "delete", UserID: plain.ID})
	assert.Equal(t, http.StatusConflict, RefusalStatus(err))
	assert.True(t, strings.HasPrefix(err.Error(), "rule pending:"))
}

func TestFailureAndCancel(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "failer1")
	restore := test.MockVariableValue(&deleteUser, func(_ context.Context, u *user_model.User, _ bool) error {
		return errors.New("injected for " + u.Name)
	})
	failedBefore := testutil.ToFloat64(Runs.WithLabelValues("failed"))
	err := SubmitDelete(t.Context(), admin, u, false)
	restore()
	require.Error(t, err)
	assert.InDelta(t, failedBefore+1, testutil.ToFloat64(Runs.WithLabelValues("failed")), 0, "slithub_erasure_runs_total failed (C5 D17)")
	var r erasure_model.Request
	_, err = db.GetEngine(t.Context()).Desc("id").Get(&r)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateFailed, r.State)
	assert.Contains(t, r.Failure, r.Pseudonym())
	assert.NotContains(t, r.Failure, "failer1")
	assert.Empty(t, r.GetReport().Irreversible)
	assert.True(t, reload(t, u.ID).ProhibitLogin)
	assert.Positive(t, r.EndEventID)

	c, err := Cancel(t.Context(), admin, r.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateCancelled, c.State)
	assert.False(t, reload(t, u.ID).ProhibitLogin)
	md := lastEvent(t, ActionCancel)
	assert.Equal(t, true, md["before"].(map[string]any)["prohibit_login"])
	assert.Equal(t, false, md["after"].(map[string]any)["prohibit_login"])

	_, err = Cancel(t.Context(), admin, r.ID)
	assert.Equal(t, http.StatusConflict, RefusalStatus(err))
	_, err = Cancel(t.Context(), admin, 424242)
	assert.Equal(t, http.StatusNotFound, RefusalStatus(err))

	// an interrupted run of an earlier process ends failed at the next RunDue; one of this process is left alone
	stale := &erasure_model.Request{Kind: "delete", SubjectType: "user", UserID: u.ID, State: erasure_model.StateRunning, RequestedBy: admin.ID,
		StartedUnix: timeutil.TimeStamp(setting.AppStartTime.Unix() - 60), PriorIsActive: true}
	stale.SetReport(&erasure_model.Report{Start: &erasure_model.Counts{AccountExists: true}})
	require.NoError(t, erasure_model.Insert(t.Context(), stale))
	fresh := &erasure_model.Request{Kind: "delete", SubjectType: "user", UserID: 2, State: erasure_model.StateRunning, RequestedBy: admin.ID,
		StartedUnix: timeutil.TimeStamp(setting.AppStartTime.Unix() + 1)}
	require.NoError(t, erasure_model.Insert(t.Context(), fresh))
	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	got, err := erasure_model.GetByID(t.Context(), stale.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateFailed, got.State)
	assert.True(t, strings.HasPrefix(got.Failure, "interrupted:"))
	got, err = erasure_model.GetByID(t.Context(), fresh.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateRunning, got.State)
	_, err = Cancel(t.Context(), admin, stale.ID)
	require.NoError(t, err)
}

func TestSubmitSelf(t *testing.T) {
	prepare(t)
	u := newUser(t, "selfdel1")
	completeBefore := testutil.ToFloat64(Runs.WithLabelValues("complete"))
	r, err := SubmitSelf(t.Context(), u, false)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateDone, r.State)
	assert.InDelta(t, completeBefore+1, testutil.ToFloat64(Runs.WithLabelValues("complete")), 0, "slithub_erasure_runs_total complete (C5 D17)")
	assert.True(t, r.SelfService)
	_, err = user_model.GetUserByID(t.Context(), u.ID)
	assert.True(t, user_model.IsErrUserNotExist(err))
	g, err := erasure_model.CommitUserByEmail(t.Context(), "selfdel1@example.com")
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, g.ID)
	_, err = user_model.GetUserByEmail(t.Context(), "selfdel1@example.com")
	assert.True(t, user_model.IsErrUserNotExist(err)) // sign-in and recovery still answer not found

	// grace 2 days: pending, sign-in blocked, run when due
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyErasureSelfGraceDays, Value: int64(2)}})
	v := newUser(t, "selfdel2")
	r, err = SubmitSelf(t.Context(), v, false)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StatePending, r.State)
	assert.True(t, reload(t, v.ID).ProhibitLogin)
	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	got, _ := erasure_model.GetByID(t.Context(), r.ID)
	assert.Equal(t, erasure_model.StatePending, got.State)
	_, err = db.GetEngine(t.Context()).Exec("UPDATE slithub_erasure SET due_unix = ? WHERE id = ?", time.Now().Unix()-1, r.ID)
	require.NoError(t, err)
	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	got, _ = erasure_model.GetByID(t.Context(), r.ID)
	assert.Equal(t, erasure_model.StateDone, got.State, got.Failure)
	assert.True(t, got.GetReport().AccountDeleted)
}

func TestEraseScrub(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "scrubme1")
	other := reload(t, 2)
	// repodeletion imports this package, so its action is defined again here
	purged := audit_model.Define("repo_purge", "Permanently deleted repository {repo}.")
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		if err := slithub_audit.RecordTx(ctx, u, audit_model.UserCreate, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: u.ID, Name: u.Name}, map[string]any{"email": u.Email}, nil); err != nil {
			return err
		}
		// X21b finding 27: repo_purge stores the repository's full name in the owner's scope
		if err := slithub_audit.RecordTxWith(ctx, other, purged, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: u.ID, Name: u.Name},
			map[string]any{"full_name": u.Name + "/gone"}, nil, map[string]any{"repo": u.Name + "/gone"}); err != nil {
			return err
		}
		// a purge stored before X21b: repository scope, the old message and no repo field
		old := audit.BuildEventAs(ctx, other, purged, audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 2, Name: u.Name + "/old"},
			map[string]any{"before": map[string]any{"full_name": u.Name + "/old"}})
		old.Message = "Permanently deleted repository " + u.Name + "/old."
		if err := slithub_audit_model.InsertChained(ctx, old); err != nil {
			return err
		}
		// X27: before and after of a collaborator event
		if err := slithub_audit.RecordTxWith(ctx, other, audit_model.RepositoryCollaboratorAccess, audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 1, Name: "user2/repo1"},
			map[string]any{"collaborator": u.Name, "user_id": u.ID}, map[string]any{"collaborator": u.Name}, map[string]any{"collaborator": u.Name, "access_mode": "read"}); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, other, audit_model.UserCreate, audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 1, Name: "user2/scrubme1"}, map[string]any{"ref": "scrubme1"}, nil)
	}))
	r, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: u.ID})
	require.NoError(t, err)
	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	got, err := erasure_model.GetByID(t.Context(), r.ID)
	require.NoError(t, err)
	require.Equal(t, erasure_model.StateDone, got.State, got.Failure)
	rep := got.GetReport()
	assert.True(t, rep.AccountDeleted)
	assert.Positive(t, rep.AuditEventsPseudonymised)

	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Find(&evs))
	for _, e := range evs {
		if e.ActorID == u.ID || e.ScopeID == u.ID && e.ScopeType == audit_model.ScopeUser {
			assert.NotContains(t, e.ActorName+e.ScopeName+e.Message+e.Metadata, "scrubme1", e.Action)
		}
		if e.Action == purged && e.ScopeType == audit_model.ScopeRepository {
			assert.NotContains(t, e.ScopeName+e.Message+e.Metadata, "scrubme1", "purge stored before X21b")
			continue
		}
		if e.Action == audit_model.RepositoryCollaboratorAccess {
			assert.NotContains(t, e.Message+e.Metadata, "scrubme1", "X27 before and after")
			continue
		}
		if e.ScopeType == audit_model.ScopeRepository && e.ActorID == other.ID {
			assert.Equal(t, "user2/scrubme1", e.ScopeName) // another user's repository named like the login stays
		}
	}
	vr, err := slithub_audit_model.Verify(t.Context())
	require.NoError(t, err)
	assert.True(t, vr.OK, "%+v", vr.FirstBroken)
	assert.Positive(t, vr.Redacted)
}

func TestSubmitImportedHostTooLong(t *testing.T) {
	admin := prepare(t)
	long := strings.Repeat("h", 256)
	_, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: long, OriginalAuthorID: 5})
	assert.Equal(t, http.StatusUnprocessableEntity, RefusalStatus(err))
	require.EqualError(t, err, "rule subject: original_host is longer than 255 characters")
	assert.EqualValues(t, 0, requests(t))
	_, err = Submit(t.Context(), admin, SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: long[:255], OriginalAuthorID: 5})
	require.NoError(t, err)
	assert.EqualValues(t, 1, requests(t))
}

func TestRunErrorScrubsSubjectNames(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "scrubber1")
	defer test.MockVariableValue(&deleteUser, func(_ context.Context, u *user_model.User, _ bool) error {
		return fmt.Errorf("boom for %s <%s>", u.Name, u.Email)
	})()
	err := SubmitDelete(t.Context(), admin, u, false)
	require.Error(t, err)
	var r erasure_model.Request
	_, gerr := db.GetEngine(t.Context()).Desc("id").Get(&r)
	require.NoError(t, gerr)
	assert.NotContains(t, err.Error(), "scrubber1")
	assert.NotContains(t, err.Error(), "scrubber1@example.com")
	assert.Contains(t, err.Error(), r.Pseudonym())
}

func TestCancelKeepsAdminFlagChangedAfterSubmit(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "demoted1")
	require.NoError(t, user_model.UpdateUserCols(t.Context(), &user_model.User{ID: u.ID, IsAdmin: true}, "is_admin"))
	r, err := Submit(t.Context(), admin, SubmitOptions{Kind: "delete", UserID: u.ID})
	require.NoError(t, err)
	require.NoError(t, user_model.UpdateUserCols(t.Context(), &user_model.User{ID: u.ID, IsAdmin: false}, "is_admin"))
	_, err = Cancel(t.Context(), admin, r.ID)
	require.NoError(t, err)
	got := reload(t, u.ID)
	assert.False(t, got.IsAdmin, "a demotion after Submit stays")
	assert.False(t, got.ProhibitLogin, "prohibit_login restored")
	after := lastEvent(t, ActionCancel)["after"].(map[string]any)
	assert.NotContains(t, after, "is_admin")
	assert.Equal(t, false, after["prohibit_login"])
}
