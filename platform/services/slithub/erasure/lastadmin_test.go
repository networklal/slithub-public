// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	erasure_model "gitea.dev/models/slithub/erasure"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_collab "gitea.dev/services/slithub/collab"
	slithub_ssoadmin "gitea.dev/services/slithub/ssoadmin"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of contract X17f sections 4.4 to 4.6 for the admission, the run and the cancel of a deletion request.

func s21User(t *testing.T, name string) *user_model.User {
	u := &user_model.User{Name: name, Email: name + "@example.com", IsActive: true}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{AllowCreateOrganization: optional.Some(true)}))
	return u
}

func s21Org(t *testing.T, owner *user_model.User, name string) *organization.Organization {
	org := &organization.Organization{Name: name, Visibility: structs.VisibleTypePublic, Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

func isOrgOwner(t *testing.T, orgID, uid int64) bool {
	ok, err := organization.IsOrganizationOwner(t.Context(), orgID, uid)
	require.NoError(t, err)
	return ok
}

func events(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func TestPlainDeleteSoleOwnerStillRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u := s21User(t, "s21-plain")
	org := s21Org(t, u, "s21-plain-org")

	require.NoError(t, slithub_collab.TakeOverSoleOwnedOrgs(ctx, admin, u, false))
	err := SubmitDelete(ctx, admin, u, false)
	require.Error(t, err)
	assert.True(t, organization.IsErrUserHasOrgs(err), "rule sole_owner: %v", err)
	assert.Zero(t, events(t, slithub_collab.ActionOrgOwnerTakeover))
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org.ID})
	assert.False(t, isOrgOwner(t, org.ID, admin.ID))
}

func TestTakeOverThenSubmitDelete(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u := s21User(t, "s21-gone")
	org := s21Org(t, u, "s21-gone-org")

	require.NoError(t, slithub_collab.TakeOverSoleOwnedOrgs(ctx, admin, u, true))
	require.NoError(t, SubmitDelete(ctx, admin, u, true))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: u.ID})
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org.ID})
	assert.True(t, isOrgOwner(t, org.ID, admin.ID))
}

// admission is one of the ways to submit a deletion of u by doer.
type admission struct {
	name string
	call func(ctx context.Context, doer, u *user_model.User) error
}

func queued(ctx context.Context, doer, u *user_model.User) error {
	_, err := Submit(ctx, doer, SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID, DeleteContributions: true})
	return err
}

var admissions = []admission{
	{"Submit", queued},
	{"SubmitDelete", func(ctx context.Context, doer, u *user_model.User) error { return SubmitDelete(ctx, doer, u, true) }},
	{"SubmitAdminDelete", func(ctx context.Context, doer, u *user_model.User) error {
		return SubmitAdminDelete(ctx, doer, u, true)
	}},
}

// lastAdminRefused checks the last-administrator refusal: bare from the synchronous paths, with its rule from Submit.
func lastAdminRefused(t *testing.T, err error, uid int64, what string) {
	t.Helper()
	var r *Refusal
	if errors.As(err, &r) {
		assert.Equal(t, "last_admin", r.Rule, what)
		assert.Equal(t, http.StatusUnprocessableEntity, r.Status, what)
		err = r.Bare
	}
	adminflagtest.Refused(t, err, uid, what)
}

// orgState is what a takeover may change in an organisation.
func orgState(t *testing.T, orgID int64) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, q := range []struct {
		name, where string
		rows        any
	}{
		{"teams", "org_id = ?", new([]*organization.Team)},
		{"team members", "org_id = ?", new([]*organization.TeamUser)},
		{"members", "org_id = ?", new([]*organization.OrgUser)},
		{"repositories and their watch counts", "owner_id = ?", new([]*repo_model.Repository)},
		{"watches", "repo_id IN (SELECT id FROM repository WHERE owner_id = ?)", new([]*repo_model.Watch)},
		{"earlier teams", "owner_id = ?", new([]*slithub_ssoenforce_model.Removal)},
	} {
		require.NoError(t, db.GetEngine(t.Context()).Where(q.where, orgID).Asc("id").Find(q.rows), q.name)
		out[q.name] = q.rows
	}
	return out
}

// TestAdmissionIsAtomic (X17f 4.4): a refused or failed admission leaves nothing, the takeover and its watches included.
func TestAdmissionIsAtomic(t *testing.T) {
	self := admission{"SubmitSelf", func(ctx context.Context, _, u *user_model.User) error { _, err := SubmitSelf(ctx, u, true); return err }}
	for _, a := range append([]admission{self}, admissions...) {
		t.Run(a.name+" of the last administrator", func(t *testing.T) {
			adminflagtest.Reset(t)
			r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
			_, org := adminflagtest.Own(t, r)
			before, doer, orgBefore := adminflagtest.Read(t, r.ID), adminflagtest.Read(t, s.ID), orgState(t, org.ID)
			lastAdminRefused(t, a.call(t.Context(), s, r), r.ID, a.name)
			adminflagtest.Unchanged(t, r.ID, before, "a refused admission")
			adminflagtest.Unchanged(t, s.ID, doer, "a refused admission")
			assert.True(t, reflect.DeepEqual(orgBefore, orgState(t, org.ID)), "the organisation changed")
			assert.Zero(t, requests(t))
			adminflagtest.Events(t, nil)
		})
	}

	t.Run("the submit event fails", func(t *testing.T) {
		ctx := t.Context()
		adminflagtest.Reset(t)
		defer test.MockVariableValue(&setting.Service.AutoWatchNewRepos, true)()
		target, doer := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
		org := s21Org(t, target, "x17f-org")
		repo, err := repo_service.CreateRepositoryDirectly(ctx, target, org.AsUser(), repo_service.CreateRepoOptions{Name: "shared"}, true)
		require.NoError(t, err)
		crew := &organization.Team{OrgID: org.ID, Name: "crew", AccessMode: perm.AccessModeRead, IncludesAllRepositories: true}
		require.NoError(t, org_service.NewTeam(ctx, crew))
		require.NoError(t, slithub_ssoenforce_model.InsertRemoval(ctx, org.ID, doer.ID, []int64{crew.ID}, target.ID))
		before, doerBefore, orgBefore := adminflagtest.Read(t, target.ID), adminflagtest.Read(t, doer.ID), orgState(t, org.ID)
		var eventsBefore, eventsAfter []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&eventsBefore))

		restore := test.MockVariableValue(&recordSubmit, func(ctx context.Context, _ *user_model.User, _ audit_model.Action, _ audit_model.EntityRef, _, _ any) error {
			if owner, err := organization.IsOrganizationOwner(ctx, org.ID, doer.ID); err != nil || !owner {
				t.Errorf("the takeover is not written before the submit event: %v %v", owner, err)
			}
			if watch, err := repo_model.GetWatch(ctx, doer.ID, repo.ID); err != nil || !watch.IsWatching() {
				t.Errorf("the watch is not written in the transaction: %v", err)
			}
			return errors.New("x17f audit stop")
		})
		err = SubmitAdminDelete(ctx, doer, target, true)
		restore()
		require.EqualError(t, err, "x17f audit stop")
		time.Sleep(2 * time.Second) // a write outside the transaction would come late
		adminflagtest.Unchanged(t, target.ID, before, "a failed admission")
		adminflagtest.Unchanged(t, doer.ID, doerBefore, "a failed admission")
		for name, now := range orgState(t, org.ID) {
			assert.True(t, reflect.DeepEqual(orgBefore[name], now), "a failed admission changed: %s", name)
		}
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&eventsAfter))
		assert.Len(t, eventsAfter, len(eventsBefore))
		assert.Zero(t, requests(t))

		// the same admission without the failure writes all of it
		require.NoError(t, SubmitAdminDelete(ctx, doer, target, true))
		assert.True(t, isOrgOwner(t, org.ID, doer.ID))
		restored, err := organization.IsTeamMember(ctx, org.ID, crew.ID, doer.ID)
		require.NoError(t, err)
		assert.True(t, restored, "the earlier team")
		watch, err := repo_model.GetWatch(ctx, doer.ID, repo.ID)
		require.NoError(t, err)
		assert.True(t, watch.IsWatching())
	})

	// r7 (A-255): audit.Record reports no error, so a lost member event must end the admission before the rejoin
	for _, c := range []struct {
		name  string
		fault func(t *testing.T) (repair func())
	}{
		{"the member event of the Owners team is refused", func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.OrganizationTeamMemberAdd, "/Owners.")
		}},
		{"the member event of the first restored team is refused", func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.OrganizationTeamMemberAdd, "/crew.")
		}},
		{"no event can be written", adminflagtest.BreakAudit},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := t.Context()
			adminflagtest.Reset(t)
			defer test.MockVariableValue(&setting.Service.AutoWatchNewRepos, true)()
			target, doer := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
			org := s21Org(t, target, "x17f-org")
			_, err := repo_service.CreateRepositoryDirectly(ctx, target, org.AsUser(), repo_service.CreateRepoOptions{Name: "shared"}, true)
			require.NoError(t, err)
			var teams []int64
			for _, name := range []string{"crew", "guild"} {
				team := &organization.Team{OrgID: org.ID, Name: name, AccessMode: perm.AccessModeRead, IncludesAllRepositories: true}
				require.NoError(t, org_service.NewTeam(ctx, team))
				teams = append(teams, team.ID)
			}
			require.NoError(t, slithub_ssoenforce_model.InsertRemoval(ctx, org.ID, doer.ID, teams, target.ID))
			before, doerBefore, orgBefore, eventsBefore := adminflagtest.Read(t, target.ID), adminflagtest.Read(t, doer.ID), orgState(t, org.ID), adminflagtest.AllEvents(t)

			repair := c.fault(t)
			actor, subject := adminflagtest.Copy(doer), adminflagtest.Copy(target)
			done := adminflagtest.Go(func() error { return SubmitAdminDelete(ctx, actor, subject, true) })
			select {
			case err = <-done:
			case <-time.After(adminflagtest.Bound):
				// Without the check a rejoin of two teams starts itself again after every lost event and never ends.
				// Without the removal record the next one has nothing to restore.
				for end := time.Now().Add(adminflagtest.Bound); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
					if _, err := slithub_ssoenforce_model.TakeRemoval(ctx, org.ID, doer.ID); err == nil {
						break // else SQLite is busy with the other call
					}
				}
				_ = adminflagtest.Wait(t, done, "the admission without its removal record")
				repair()
				time.Sleep(2 * time.Second) // its late writes must not meet the next test
				require.FailNow(t, "the admission did not end by itself")
			}
			repair()
			assert.Error(t, err, "an admission without its event reports success")
			time.Sleep(2 * time.Second) // a write outside the transaction would come late
			adminflagtest.Unchanged(t, target.ID, before, "a failed admission")
			adminflagtest.Unchanged(t, doer.ID, doerBefore, "a failed admission")
			for name, now := range orgState(t, org.ID) {
				assert.True(t, reflect.DeepEqual(orgBefore[name], now), "a failed admission changed: %s", name)
			}
			assert.True(t, reflect.DeepEqual(eventsBefore, adminflagtest.AllEvents(t)), "a failed admission left an event")
			assert.Zero(t, events(t, slithub_ssoadmin.ActionSSOMemberRestore))
			assert.Zero(t, requests(t))

			// the same admission without the fault
			require.NoError(t, SubmitAdminDelete(ctx, doer, target, true))
			assert.True(t, adminflagtest.Gone(t, target.ID))
			assert.True(t, isOrgOwner(t, org.ID, doer.ID))
			for _, id := range teams {
				restored, err := organization.IsTeamMember(ctx, org.ID, id, doer.ID)
				require.NoError(t, err)
				assert.True(t, restored, "an earlier team")
			}
			assert.EqualValues(t, 1, events(t, slithub_ssoadmin.ActionSSOMemberRestore))
			assert.EqualValues(t, 1, events(t, slithub_collab.ActionOrgOwnerTakeover))
			assert.EqualValues(t, 1, events(t, ActionSubmit))
			assert.EqualValues(t, 1, requests(t))
		})
	}
}

// TestAdmissionContest (X17f 4.4): an admission that waited is judged by what the first one committed.
func TestAdmissionContest(t *testing.T) {
	start := func(t *testing.T) (r1, r2, s *user_model.User) {
		adminflagtest.Reset(t)
		return adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Setup(t)
	}

	for _, a := range admissions[:2] {
		t.Run("each other, "+a.name, func(t *testing.T) {
			r1, r2, _ := start(t)
			before := map[int64]adminflagtest.State{r1.ID: adminflagtest.Read(t, r1.ID), r2.ID: adminflagtest.Read(t, r2.ID)}
			target1, target2 := adminflagtest.Copy(r1), adminflagtest.Copy(r2)
			errs := adminflagtest.Together(t,
				func() error { return a.call(t.Context(), r1, target2) },
				func() error { return a.call(t.Context(), r2, target1) })
			winner, target, refused := r1, r2, errs[1]
			if errs[0] != nil {
				winner, target, refused = r2, r1, errs[0]
				require.NoError(t, errs[1])
			}
			require.Error(t, refused)
			assert.Equal(t, http.StatusForbidden, RefusalStatus(refused), "%v", refused)
			adminflagtest.Unchanged(t, winner.ID, before[winner.ID], "the refused admission")
			want := map[string]int64{"erasure_submit": 1}
			if a.name == "Submit" {
				require.Len(t, adminflagtest.Requests(t, target.ID), 1)
				assert.True(t, reload(t, target.ID).ProhibitLogin)
			} else {
				assert.True(t, adminflagtest.Gone(t, target.ID))
				want["erasure_complete"], want["user:delete"] = 1, 1
			}
			adminflagtest.Events(t, want)
			assert.EqualValues(t, 1, requests(t))
		})

		t.Run("both by the setup account, "+a.name, func(t *testing.T) {
			r1, r2, s := start(t)
			before := map[int64]adminflagtest.State{r1.ID: adminflagtest.Read(t, r1.ID), r2.ID: adminflagtest.Read(t, r2.ID)}
			errs := adminflagtest.Together(t,
				func() error { return a.call(t.Context(), s, r1) },
				func() error { return a.call(t.Context(), s, r2) })
			left, refused := r2, errs[1]
			if errs[0] != nil {
				left, refused = r1, errs[0]
				require.NoError(t, errs[1])
			}
			lastAdminRefused(t, refused, left.ID, "the second admission")
			adminflagtest.Unchanged(t, left.ID, before[left.ID], "the refused admission")
			assert.EqualValues(t, 1, requests(t))
		})
	}

	t.Run("a queued request", func(t *testing.T) {
		r1, r2, s := start(t)
		require.NoError(t, queued(t.Context(), s, r2))
		adminflagtest.RefusesAll(t, r1.ID)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1})
	})

	t.Run("a running request", func(t *testing.T) {
		r1, r2, s := start(t)
		reached, goOn := make(chan struct{}, 1), make(chan struct{})
		defer test.MockVariableValue(&deleteUser, func(ctx context.Context, u *user_model.User, purge bool) error {
			reached <- struct{}{}
			select {
			case <-goOn:
				return user_service.DeleteUser(ctx, u, purge)
			case <-ctx.Done(): // the test failed before it released the run
				return ctx.Err()
			case <-time.After(2 * adminflagtest.Bound):
				return errors.New("the test did not release the run")
			}
		})()
		done := adminflagtest.Go(func() error { return SubmitDelete(t.Context(), s, r2, false) })
		adminflagtest.Wait(t, reached, "the run")
		adminflagtest.RefusesAll(t, r1.ID)
		close(goOn)
		require.NoError(t, adminflagtest.Wait(t, done, "the request"))
		assert.True(t, adminflagtest.Gone(t, r2.ID))
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_complete": 1, "user:delete": 1})
	})

	t.Run("one target twice", func(t *testing.T) {
		r1, r2, s := start(t)
		errs := adminflagtest.Together(t,
			func() error { return queued(t.Context(), s, r2) },
			func() error { return queued(t.Context(), r1, r2) })
		refused := errs[1]
		if errs[0] != nil {
			refused = errs[0]
			require.NoError(t, errs[1])
		}
		var r *Refusal
		require.ErrorAs(t, refused, &r)
		assert.Equal(t, http.StatusConflict, r.Status)
		assert.Equal(t, "pending", r.Rule)
		assert.Len(t, adminflagtest.Requests(t, r2.ID), 1)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1})
	})
}

// legacy writes a request as a build before X17f left it: nobody knows who holds the block.
func legacy(t *testing.T, u *user_model.User, state string, started timeutil.TimeStamp, report string) *erasure_model.Request {
	t.Helper()
	adminflagtest.SetCols(t, u.ID, &user_model.User{ProhibitLogin: true}, "prohibit_login")
	r := &erasure_model.Request{Kind: erasure_model.KindDelete, SubjectType: erasure_model.SubjectUser, UserID: u.ID, State: state, StartedUnix: started, Report: report}
	require.NoError(t, erasure_model.Insert(t.Context(), r))
	return r
}

// TestLegacyRequests (X17f 4.5): requests that an older build admitted never remove the last administrator and never
// open a sign-in.
func TestLegacyRequests(t *testing.T) {
	ctx := t.Context()
	runDue := func() error { return RunDue(ctx, user_model.NewGhostUser()) }
	failedOnce := func(t *testing.T, u *user_model.User) {
		t.Helper()
		list := adminflagtest.Requests(t, u.ID)
		require.Len(t, list, 1)
		assert.Equal(t, erasure_model.StateFailed, list[0].State)
		assert.Contains(t, list[0].Failure, "rule last_admin:")
		assert.Equal(t, erasure_model.HoldUnknown, list[0].LoginHold)
		assert.Empty(t, list[0].GetReport().Irreversible)
		got := reload(t, u.ID)
		assert.True(t, got.IsAdmin)
		assert.True(t, got.ProhibitLogin, "the block stays")
	}

	t.Run("the last administrator", func(t *testing.T) {
		adminflagtest.Reset(t)
		r := adminflagtest.Account(t, "regular", true)
		adminflagtest.Setup(t)
		adminflagtest.Own(t, r)
		legacy(t, r, erasure_model.StatePending, 0, "")
		owned := adminflagtest.Read(t, r.ID)["repositories"]
		for range 2 {
			require.NoError(t, runDue())
			failedOnce(t, r)
			assert.True(t, reflect.DeepEqual(owned, adminflagtest.Read(t, r.ID)["repositories"]))
			adminflagtest.Events(t, map[string]int64{"erasure_fail": 1})
		}
	})

	for _, c := range []struct {
		name    string
		swapped bool
		workers int
	}{
		{"both, one worker", false, 1},
		{"both in the other order, one worker", true, 1},
		{"both, two workers", false, 2},
		{"both in the other order, two workers", true, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			adminflagtest.Reset(t)
			r1, r2 := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
			adminflagtest.Setup(t)
			if c.swapped {
				r1, r2 = r2, r1
			}
			legacy(t, r1, erasure_model.StatePending, 0, "")
			legacy(t, r2, erasure_model.StatePending, 0, "")
			var workers []<-chan error
			for range c.workers {
				workers = append(workers, adminflagtest.Go(runDue))
			}
			for _, w := range workers {
				require.NoError(t, adminflagtest.Wait(t, w, "RunDue"))
			}
			failedOnce(t, r1)
			failedOnce(t, r2)
			adminflagtest.Events(t, map[string]int64{"erasure_fail": 2})
		})
	}

	t.Run("failure, cancel, retry and its cancel", func(t *testing.T) {
		adminflagtest.Reset(t)
		r1, r2 := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
		adminflagtest.Setup(t)
		old := legacy(t, r2, erasure_model.StatePending, 0, "")
		// the run fails for another reason than the last administrator
		require.NoError(t, db.Insert(ctx, &repo_model.Repository{OwnerID: r2.ID, OwnerName: r2.Name, Name: "blocker", LowerName: "blocker"}))
		closed := func(step string) {
			t.Helper()
			assert.True(t, reload(t, r2.ID).ProhibitLogin, step)
			adminflagtest.Refused(t, adminflag.RefuseLastAdmin(ctx, r1), r1.ID, step)
			for _, r := range adminflagtest.Requests(t, r2.ID) {
				assert.Equal(t, erasure_model.HoldUnknown, r.LoginHold, step)
			}
		}
		require.NoError(t, runDue())
		assert.Contains(t, adminflagtest.Requests(t, r2.ID)[0].Failure, "rule owns_repos:")
		closed("failure")
		_, err := Cancel(ctx, r1, old.ID)
		require.NoError(t, err)
		closed("cancel")
		retry, err := Submit(ctx, r1, SubmitOptions{Kind: erasure_model.KindDelete, UserID: r2.ID, DeleteContributions: true})
		require.NoError(t, err)
		closed("retry")
		_, err = Cancel(ctx, r1, retry.ID)
		require.NoError(t, err)
		closed("cancel of the retry")

		require.NoError(t, user_service.UpdateAuth(ctx, reload(t, r2.ID), &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(false)}))
		assert.False(t, reload(t, r2.ID).ProhibitLogin)
		require.NoError(t, adminflag.RefuseLastAdmin(ctx, r1), "the account counts again")
	})
}

// boot is the second in which the process of the recovery tests started.
const boot = 1_700_000_000

// startedAt sets the start of the process to the second sec until the test ends.
func startedAt(t *testing.T, sec int64) {
	t.Helper()
	t.Cleanup(test.MockVariableValue(&setting.AppStartTime, time.Unix(sec, 0)))
}

func reportOf(memberships int64, steps ...erasure_model.Step) string {
	r := &erasure_model.Request{}
	r.SetReport(&erasure_model.Report{Start: &erasure_model.Counts{AccountExists: true, Memberships: memberships}, Irreversible: steps})
	return r.Report
}

// TestInterruptedKeepsSteps (X17f 4.5): the end of an interrupted run keeps the recorded steps, the block and the holds.
func TestInterruptedKeepsSteps(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "interrupted", false)
	r := legacy(t, u, erasure_model.StateRunning, boot-60, reportOf(3,
		erasure_model.Step{Step: "issues_deleted", Count: 5}, erasure_model.Step{Step: "memberships_removed", Count: 1}))
	require.NoError(t, erasure_model.HoldPurge(erasure_model.WithRequest(ctx, r.ID), u.ID))
	for _, start := range []int64{boot, boot + 60} {
		startedAt(t, start)
		require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
		got, err := erasure_model.GetByID(ctx, r.ID)
		require.NoError(t, err)
		assert.Equal(t, erasure_model.StateFailed, got.State)
		assert.ElementsMatch(t, []erasure_model.Step{{Step: "issues_deleted", Count: 5}, {Step: "memberships_removed", Count: 3}}, got.GetReport().Irreversible)
		assert.True(t, reload(t, u.ID).ProhibitLogin)
		assert.EqualValues(t, 1, adminflagtest.Holds(t, u.ID))
		adminflagtest.Events(t, map[string]int64{"erasure_fail": 1})
	}

	v := adminflagtest.Account(t, "unreadable", false)
	const unreadable = `{"irreversible":[{"step"`
	r = legacy(t, v, erasure_model.StateRunning, boot-60, unreadable)
	require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
	_, err := Cancel(ctx, doer, r.ID)
	require.Error(t, err)
	assert.False(t, IsRefusal(err), "%v", err)
	got, err := erasure_model.GetByID(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateFailed, got.State)
	assert.Equal(t, "interrupted: the stored report is unreadable", got.Failure)
	assert.Equal(t, unreadable, got.Report)
	assert.True(t, reload(t, v.ID).ProhibitLogin)
	adminflagtest.Events(t, map[string]int64{"erasure_fail": 2})
}

// TestRecoveryBoundary (X17f 4.5): a request of the second in which the process started stays running and protective;
// the first start in a later second ends it once.
func TestRecoveryBoundary(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	r1, r2, plain := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Account(t, "plain", false)
	startedAt(t, boot)
	steps := []erasure_model.Step{{Step: "issues_deleted", Count: 5}, {Step: "memberships_removed", Count: 1}}
	same := legacy(t, r2, erasure_model.StateRunning, boot, reportOf(2, steps...))
	later := legacy(t, plain, erasure_model.StateRunning, boot+1, reportOf(2, steps...))
	for _, r := range []*erasure_model.Request{same, later} {
		require.NoError(t, erasure_model.HoldPurge(erasure_model.WithRequest(ctx, r.ID), r.UserID))
	}
	state := func(id int64) string {
		r, err := erasure_model.GetByID(ctx, id)
		require.NoError(t, err)
		return r.State
	}

	require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
	assert.Equal(t, erasure_model.StateRunning, state(same.ID))
	assert.Equal(t, erasure_model.StateRunning, state(later.ID))
	adminflagtest.Refused(t, adminflag.RefuseLastAdmin(ctx, r1), r1.ID, "the target of the running request does not count")
	_, err := Cancel(ctx, r1, same.ID)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, RefusalStatus(err), "%v", err)
	adminflagtest.Events(t, nil)

	startedAt(t, boot+1)
	for range 2 {
		require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
		assert.Equal(t, erasure_model.StateFailed, state(same.ID))
		assert.Equal(t, erasure_model.StateRunning, state(later.ID))
		adminflagtest.Events(t, map[string]int64{"erasure_fail": 1})
	}
	got, err := erasure_model.GetByID(ctx, same.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []erasure_model.Step{{Step: "issues_deleted", Count: 5}, {Step: "memberships_removed", Count: 2}}, got.GetReport().Irreversible)
	assert.True(t, reload(t, r2.ID).ProhibitLogin)
	assert.EqualValues(t, 1, adminflagtest.Holds(t, r2.ID))
	assert.EqualValues(t, 1, adminflagtest.Holds(t, plain.ID))
}

// TestCancelOwnership (X17f 4.5, 4.6): the last cancel opens the sign-in, and a request is cancelled or run, never both.
func TestCancelOwnership(t *testing.T) {
	ctx := t.Context()
	submit := func(t *testing.T, doer, u *user_model.User) *erasure_model.Request {
		t.Helper()
		r, err := Submit(ctx, doer, SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		return r
	}
	failRun := func(context.Context, *user_model.User, bool) error { return errors.New("x17f run stop") }

	for name, oldFirst := range map[string]bool{"the failed request first": true, "its retry first": false} {
		t.Run(name, func(t *testing.T) {
			adminflagtest.Reset(t)
			doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
			defer test.MockVariableValue(&deleteUser, failRun)()
			old := submit(t, doer, u)
			require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
			retry := submit(t, doer, u)
			require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
			order := []*erasure_model.Request{old, retry}
			if !oldFirst {
				order[0], order[1] = retry, old
			}
			for i, r := range order {
				require.True(t, reload(t, u.ID).ProhibitLogin, "before cancel %d", i+1)
				_, err := Cancel(ctx, doer, r.ID)
				require.NoError(t, err)
			}
			assert.False(t, reload(t, u.ID).ProhibitLogin, "after both cancels")
			adminflagtest.Events(t, map[string]int64{"erasure_submit": 2, "erasure_fail": 2, "erasure_cancel": 2})
		})
	}

	t.Run("cancelled while the worker claims", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		r := submit(t, doer, u)
		require.NoError(t, adminflagtest.Behind(t, func(ctx context.Context) error { _, err := Cancel(ctx, doer, r.ID); return err },
			func() error { return RunDue(ctx, user_model.NewGhostUser()) }))
		assert.Equal(t, erasure_model.StateCancelled, adminflagtest.Requests(t, u.ID)[0].State)
		assert.False(t, reload(t, u.ID).ProhibitLogin)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_cancel": 1})
	})

	t.Run("cancelled after the claim", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		r := submit(t, doer, u)
		var cancelErr error
		defer test.MockVariableValue(&deleteUser, func(ctx context.Context, u *user_model.User, purge bool) error {
			_, cancelErr = Cancel(ctx, doer, r.ID)
			return user_service.DeleteUser(ctx, u, purge)
		})()
		require.NoError(t, RunDue(ctx, user_model.NewGhostUser()))
		require.Error(t, cancelErr)
		assert.Equal(t, http.StatusConflict, RefusalStatus(cancelErr), "%v", cancelErr)
		assert.True(t, adminflagtest.Gone(t, u.ID))
		got, err := erasure_model.GetByID(ctx, r.ID)
		require.NoError(t, err)
		assert.Equal(t, erasure_model.StateDone, got.State, got.Failure)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_complete": 1, "user:delete": 1})
	})

	t.Run("another failure of an administrator's request", func(t *testing.T) {
		adminflagtest.Reset(t)
		r1, r2 := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
		adminflagtest.Setup(t)
		defer test.MockVariableValue(&deleteUser, failRun)()
		require.Error(t, SubmitDelete(ctx, r1, r2, false))
		assert.True(t, reload(t, r2.ID).ProhibitLogin)
		assert.True(t, reload(t, r2.ID).IsAdmin)
		assert.Equal(t, erasure_model.HoldHeld, adminflagtest.Requests(t, r2.ID)[0].LoginHold)
		adminflagtest.Refused(t, adminflag.RefuseLastAdmin(ctx, r1), r1.ID, "the failed target does not count")
	})
}

// TestDeletionWithSpareAdmin (X17f 4.4, BR-ORG-02-004 #2): an administrator purges another one who owns an
// organisation alone; the acting administrator takes it over.
func TestDeletionWithSpareAdmin(t *testing.T) {
	adminflagtest.Reset(t)
	r1, r2 := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
	adminflagtest.Setup(t)
	_, org := adminflagtest.Own(t, r1)
	require.NoError(t, SubmitAdminDelete(t.Context(), r2, r1, true))
	assert.True(t, adminflagtest.Gone(t, r1.ID))
	assert.True(t, isOrgOwner(t, org.ID, r2.ID))
	list := adminflagtest.Requests(t, r1.ID)
	require.Len(t, list, 1)
	assert.Equal(t, erasure_model.StateDone, list[0].State, list[0].Failure)
	assert.Zero(t, adminflagtest.Holds(t, r1.ID))
	adminflagtest.Events(t, map[string]int64{"org_owner_takeover": 1, "erasure_submit": 1, "erasure_complete": 1, "user:delete": 1})
}

// TestSubmitShowsHolds (X17f 4.6): the submit event shows who held the block of the account before and after it.
func TestSubmitShowsHolds(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
	// the sign-in is open although a failed request still has its hold
	old := &erasure_model.Request{Kind: erasure_model.KindDelete, SubjectType: erasure_model.SubjectUser, UserID: u.ID, State: erasure_model.StateFailed, LoginHold: erasure_model.HoldHeld}
	require.NoError(t, erasure_model.Insert(ctx, old))
	before := adminflagtest.Read(t, u.ID)
	submit := func() (*erasure_model.Request, error) {
		return Submit(ctx, doer, SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID})
	}

	restore := test.MockVariableValue(&recordSubmit, func(context.Context, *user_model.User, audit_model.Action, audit_model.EntityRef, any, any) error {
		return errors.New("x17f audit stop")
	})
	_, err := submit()
	restore()
	require.EqualError(t, err, "x17f audit stop")
	adminflagtest.Unchanged(t, u.ID, before, "a failed admission")

	r, err := submit()
	require.NoError(t, err)
	list := adminflagtest.EventsOf(t, ActionSubmit)
	require.Len(t, list, 1)
	shown := audit_model.DecodeMetadata(list[0].Metadata)
	oldID, newID := strconv.FormatInt(old.ID, 10), strconv.FormatInt(r.ID, 10)
	assert.Equal(t, map[string]any{oldID: erasure_model.HoldHeld}, shown["before"].(map[string]any)["login_holds"])
	assert.Equal(t, map[string]any{oldID: erasure_model.HoldEnded, newID: erasure_model.HoldHeld}, shown["after"].(map[string]any)["login_holds"])
}

// keepRepository makes the database refuse to delete one repository row until the test ends.
func keepRepository(t *testing.T, id int64) {
	t.Helper()
	trigger := "CREATE TRIGGER x17f_keep_repository BEFORE DELETE ON repository FOR EACH ROW WHEN (OLD.id = " + strconv.FormatInt(id, 10) + ") "
	create := []string{trigger + "BEGIN SELECT RAISE(ABORT, 'x17f stop'); END"}
	drop := "DROP TRIGGER x17f_keep_repository"
	if setting.Database.Type.IsPostgreSQL() {
		create = []string{
			"CREATE FUNCTION x17f_keep_repository() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'x17f stop'; END $$",
			trigger + "EXECUTE FUNCTION x17f_keep_repository()",
		}
		drop = "DROP FUNCTION x17f_keep_repository() CASCADE" // with its trigger
	}
	ctx := context.WithoutCancel(t.Context())
	for _, sql := range create {
		_, err := db.GetEngine(ctx).Exec(sql)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := db.GetEngine(ctx).Exec(drop)
		assert.NoError(t, err)
	})
}

// TestRequestPurgeAudit (X17f 4.3, A-249): the purge of a deletion request records its disabling write, with who runs
// it and who asked for it.
func TestRequestPurgeAudit(t *testing.T) {
	ctx := t.Context()
	start := func(t *testing.T) (doer, u *user_model.User) {
		t.Helper()
		adminflagtest.Reset(t)
		doer, u = adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", true)
		adminflagtest.SetCols(t, u.ID, &user_model.User{MaxRepoCreation: 7}, "max_repo_creation")
		return doer, adminflagtest.Reload(t, u.ID)
	}
	// started checks the only event of the purge and the state of its request
	started := func(t *testing.T, u *user_model.User, actorID, requestedBy int64, state string) {
		t.Helper()
		reqs := adminflagtest.Requests(t, u.ID)
		require.Len(t, reqs, 1)
		assert.Equal(t, state, reqs[0].State, reqs[0].Failure)
		list := adminflagtest.EventsOf(t, adminflag.ActionPurgeStart)
		require.Len(t, list, 1)
		assert.Equal(t, actorID, list[0].ActorID)
		assert.Equal(t, u.ID, list[0].ScopeID)
		shown := audit_model.DecodeMetadata(list[0].Metadata)
		before, _ := shown["before"].(map[string]any)
		after, _ := shown["after"].(map[string]any)
		assert.Equal(t, true, before["is_admin"])
		assert.Equal(t, true, before["prohibit_login"], "the block of the admission")
		assert.Empty(t, before["purge_holds"])
		assert.Equal(t, false, after["is_admin"])
		assert.EqualValues(t, requestedBy, after["requested_by"])
		holds, _ := after["purge_holds"].(map[string]any)
		require.Len(t, holds, 1)
		for _, id := range holds {
			assert.EqualValues(t, reqs[0].ID, id)
		}
	}

	t.Run("an administrator deletes", func(t *testing.T) {
		doer, u := start(t)
		require.NoError(t, SubmitAdminDelete(ctx, doer, u, true))
		assert.True(t, adminflagtest.Gone(t, u.ID))
		started(t, u, doer.ID, doer.ID, erasure_model.StateDone)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_complete": 1, "user:delete": 1})
	})

	t.Run("the scheduled run", func(t *testing.T) {
		doer, u := start(t)
		_, err := Submit(ctx, doer, SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID, DeleteContributions: true})
		require.NoError(t, err)
		require.NoError(t, RunDue(ctx, nil))
		assert.True(t, adminflagtest.Gone(t, u.ID))
		started(t, u, user_model.GhostUserID, doer.ID, erasure_model.StateDone)
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_complete": 1, "user:delete": 1})
	})

	t.Run("the event cannot be written", func(t *testing.T) {
		doer, u := start(t)
		var admitted *user_model.User
		defer test.MockVariableValue(&deleteUser, func(ctx context.Context, target *user_model.User, purge bool) error {
			admitted = adminflagtest.Reload(t, target.ID)
			repair := adminflagtest.BreakAudit(t)
			defer repair()
			return user_service.DeleteUser(ctx, target, purge)
		})()
		require.Error(t, SubmitAdminDelete(ctx, doer, u, true))
		require.NotNil(t, admitted)
		got := reload(t, u.ID)
		for name, same := range map[string]bool{ // by name only, so no hash reaches the output
			"administrator flag": got.IsAdmin && admitted.IsAdmin,
			"active flag":        got.IsActive && admitted.IsActive,
			"restriction":        !got.IsRestricted && !admitted.IsRestricted,
			"sign-in block":      got.ProhibitLogin && admitted.ProhibitLogin,
			"password":           got.Passwd != "" && got.Passwd == admitted.Passwd && got.Salt == admitted.Salt && got.PasswdHashAlgo == admitted.PasswdHashAlgo,
			"repository limit":   got.MaxRepoCreation == 7 && admitted.MaxRepoCreation == 7,
		} {
			assert.True(t, same, "a purge without its event changed the %s", name)
		}
		reqs := adminflagtest.Requests(t, u.ID)
		require.Len(t, reqs, 1)
		assert.Equal(t, erasure_model.StateFailed, reqs[0].State)
		assert.Zero(t, adminflagtest.Holds(t, u.ID))
		assert.Empty(t, adminflagtest.EventsOf(t, adminflag.ActionPurgeStart))
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_fail": 1})
	})

	t.Run("the deletion fails later", func(t *testing.T) {
		doer, u := start(t)
		repo, err := repo_service.CreateRepositoryDirectly(ctx, u, u, repo_service.CreateRepoOptions{Name: "kept"}, true)
		require.NoError(t, err)
		keepRepository(t, repo.ID)
		require.ErrorContains(t, SubmitAdminDelete(ctx, doer, u, true), "x17f stop")
		started(t, u, doer.ID, doer.ID, erasure_model.StateFailed)
		assert.EqualValues(t, 1, adminflagtest.Holds(t, u.ID))
		assert.False(t, reload(t, u.ID).IsAdmin)
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1, "erasure_fail": 1})
	})
}
