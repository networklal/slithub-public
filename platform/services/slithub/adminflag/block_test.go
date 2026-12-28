// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag_test

import (
	"context"
	"reflect"
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pending     = slithub_erasure_model.StatePending
	running     = slithub_erasure_model.StateRunning
	failed      = slithub_erasure_model.StateFailed
	cancelled   = slithub_erasure_model.StateCancelled
	done        = slithub_erasure_model.StateDone
	unknown     = slithub_erasure_model.HoldUnknown
	held        = slithub_erasure_model.HoldHeld
	independent = slithub_erasure_model.HoldIndependent
	ended       = slithub_erasure_model.HoldEnded
)

// holdCase is the account before a rule of block.go runs: its block, its requests and its SCIM deprovision.
type holdCase struct {
	blocked     bool
	requests    [][2]string // state and login_hold
	deprovision bool
	priorBlock  bool // prior_prohibit_login of the deprovision
}

// prepare writes the rows of the case; they are the input of the rule.
func (c holdCase) prepare(t *testing.T, u *user_model.User) []*slithub_erasure_model.Request {
	t.Helper()
	for _, bean := range []any{new(slithub_erasure_model.Request), new(slithub_scim_model.Mapping)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	adminflagtest.SetCols(t, u.ID, &user_model.User{ProhibitLogin: c.blocked}, "prohibit_login")
	var rows []*slithub_erasure_model.Request
	for _, r := range c.requests {
		row := &slithub_erasure_model.Request{Kind: slithub_erasure_model.KindDelete, SubjectType: slithub_erasure_model.SubjectUser, UserID: u.ID, State: r[0], LoginHold: r[1]}
		require.NoError(t, slithub_erasure_model.Insert(t.Context(), row))
		rows = append(rows, row)
	}
	m := &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: u.ID, PriorProhibitLogin: c.priorBlock, PriorIsActive: true}
	if c.deprovision {
		m.DeprovisionedUnix = 10
	}
	require.NoError(t, slithub_scim_model.Insert(t.Context(), m))
	return rows
}

// locked runs f as its callers do: in one transaction, after LockTarget, with the account read again.
func locked(ctx context.Context, id int64, f func(ctx context.Context, u *user_model.User) error) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := adminflag.LockTarget(ctx, &user_model.User{ID: id}); err != nil {
			return err
		}
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil {
			return err
		}
		return f(ctx, u)
	})
}

func holdsOf(t *testing.T, id int64) (holds []string) {
	t.Helper()
	for _, r := range adminflagtest.Requests(t, id) {
		holds = append(holds, r.LoginHold)
	}
	return holds
}

// failDue lets the pending request of u fail: u owns a repository while it runs, which no rule of X17f touches.
func failDue(t *testing.T, u *user_model.User) {
	t.Helper()
	repo := &repo_model.Repository{OwnerID: u.ID, OwnerName: u.Name, Name: "blocker", LowerName: "blocker"}
	require.NoError(t, db.Insert(t.Context(), repo))
	require.NoError(t, slithub_erasure.RunDue(t.Context(), user_model.NewGhostUser()))
	_, err := db.GetEngine(t.Context()).ID(repo.ID).Delete(new(repo_model.Repository))
	require.NoError(t, err)
}

// TestLoginHold (X17f 4.6): who holds a sign-in block, rule by rule and through the life of a request.
func TestLoginHold(t *testing.T) {
	adminflagtest.Reset(t)
	doer := adminflagtest.Account(t, "doer", true)
	u := adminflagtest.Account(t, "held-user", false)
	blockedNow := func() bool { return adminflagtest.Reload(t, u.ID).ProhibitLogin }
	priorNow := func() bool {
		m, err := slithub_scim_model.Get(t.Context(), slithub_scim_model.KindUser, u.ID)
		require.NoError(t, err)
		require.NotNil(t, m)
		return m.PriorProhibitLogin
	}

	t.Run("SetBlock", func(t *testing.T) {
		for _, blocked := range []bool{false, true} {
			decided := ended
			if blocked {
				decided = independent
			}
			for _, hold := range []string{unknown, held, independent, ended} {
				for _, deprovision := range []bool{false, true} {
					c := holdCase{blocked: !blocked, deprovision: deprovision, priorBlock: !blocked}
					for _, state := range []string{pending, running, failed, cancelled, done} {
						c.requests = append(c.requests, [2]string{state, hold})
					}
					c.prepare(t, u)
					require.NoError(t, locked(t.Context(), u.ID, func(ctx context.Context, u *user_model.User) error { return adminflag.SetBlock(ctx, u, blocked) }))
					want := []string{decided, decided, decided, hold, hold}
					if hold == unknown {
						want[3] = decided // a cancelled request of unknown owner ends with an explicit decision
					}
					assert.Equal(t, want, holdsOf(t, u.ID), "from %q to blocked %v", hold, blocked)
					assert.Equal(t, blocked, blockedNow())
					assert.Equal(t, blocked == deprovision, priorNow(), "the stored prior value follows only while deprovisioned")
				}
			}
		}
	})

	t.Run("HoldForRequest", func(t *testing.T) {
		for _, c := range []struct {
			holdCase
			want  string
			after []string
		}{
			{holdCase{requests: [][2]string{{failed, held}, {failed, unknown}, {failed, independent}, {cancelled, unknown}, {cancelled, ended}}}, held, []string{ended, ended, ended, ended, ended}},
			{holdCase{blocked: true}, independent, nil},
			{holdCase{blocked: true, requests: [][2]string{{failed, held}}}, held, []string{held}},
			{holdCase{blocked: true, requests: [][2]string{{failed, unknown}}}, unknown, []string{unknown}},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, unknown}}}, unknown, []string{unknown}},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, unknown}, {failed, held}}}, unknown, []string{unknown, held}},
			{holdCase{blocked: true, requests: [][2]string{{failed, independent}, {done, held}, {cancelled, ended}}}, independent, []string{independent, held, ended}},
			{holdCase{blocked: true, deprovision: true}, held, nil},
			{holdCase{blocked: true, deprovision: true, priorBlock: true}, independent, nil},
			{holdCase{blocked: true, deprovision: true, priorBlock: true, requests: [][2]string{{failed, held}}}, held, []string{held}},
		} {
			c.prepare(t, u)
			var got string
			require.NoError(t, locked(t.Context(), u.ID, func(ctx context.Context, u *user_model.User) (err error) {
				got, err = adminflag.HoldForRequest(ctx, u)
				return err
			}))
			assert.Equal(t, c.want, got, "%+v", c.holdCase)
			assert.Equal(t, c.after, holdsOf(t, u.ID), "%+v", c.holdCase)
			assert.Equal(t, c.blocked, blockedNow(), "the admission writes the block, not this rule")
		}
	})

	t.Run("EndRequestHold", func(t *testing.T) {
		for _, c := range []struct {
			holdCase // the first request is the one that ends; its state is cancelled already
			want     string
			open     bool
		}{
			{holdCase{blocked: true, requests: [][2]string{{cancelled, held}}}, ended, true},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, held}, {failed, held}}}, ended, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, held}, {failed, unknown}}}, ended, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, held}, {cancelled, unknown}}}, ended, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, held}, {failed, ended}, {cancelled, ended}, {done, held}}}, ended, true},
			{holdCase{blocked: true, deprovision: true, requests: [][2]string{{cancelled, held}}}, ended, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, unknown}}}, unknown, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, independent}}}, independent, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, ended}}}, ended, false},
		} {
			rows := c.prepare(t, u)
			require.NoError(t, locked(t.Context(), u.ID, func(ctx context.Context, u *user_model.User) error { return adminflag.EndRequestHold(ctx, rows[0], u) }))
			assert.Equal(t, c.want, holdsOf(t, u.ID)[0], "%+v", c.holdCase)
			assert.Equal(t, !c.open, blockedNow(), "%+v", c.holdCase)
		}
	})

	t.Run("SCIM", func(t *testing.T) {
		for _, c := range []struct {
			holdCase
			prior bool // what a deprovision stores
			stays bool // the block after a reinstate with an open prior value
		}{
			{holdCase{}, false, false},
			{holdCase{blocked: true}, true, false},
			{holdCase{blocked: true, requests: [][2]string{{pending, held}}}, false, true},
			{holdCase{blocked: true, requests: [][2]string{{failed, held}}}, false, true},
			{holdCase{blocked: true, requests: [][2]string{{failed, held}, {cancelled, unknown}}}, true, true},
			{holdCase{blocked: true, requests: [][2]string{{running, unknown}}}, true, true},
			{holdCase{blocked: true, requests: [][2]string{{failed, independent}}}, true, false},
			{holdCase{blocked: true, requests: [][2]string{{cancelled, ended}, {done, held}}}, true, false},
		} {
			c.prepare(t, u)
			require.NoError(t, locked(t.Context(), u.ID, func(ctx context.Context, u *user_model.User) error {
				got, err := adminflag.PriorForSCIM(ctx, u)
				if err != nil {
					return err
				}
				assert.Equal(t, c.prior, got, "%+v", c.holdCase)
				for _, prior := range []bool{false, true} {
					stays, err := adminflag.BlockAfterReinstate(ctx, u, prior)
					if err != nil {
						return err
					}
					assert.Equal(t, prior || c.stays, stays, "%+v, prior %v", c.holdCase, prior)
				}
				return nil
			}))
		}
	})

	submit := func(t *testing.T) *slithub_erasure_model.Request {
		t.Helper()
		r, err := slithub_erasure.Submit(t.Context(), doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		return r
	}
	cancel := func(t *testing.T, r *slithub_erasure_model.Request) {
		t.Helper()
		got, err := slithub_erasure.Cancel(t.Context(), doer, r.ID)
		require.NoError(t, err)
		assert.Equal(t, cancelled, got.State)
	}
	setBlock := func(t *testing.T, blocked bool) {
		t.Helper()
		require.NoError(t, user_service.UpdateAuth(t.Context(), adminflagtest.Reload(t, u.ID), &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(blocked)}))
	}

	t.Run("an independent block stays", func(t *testing.T) {
		for _, before := range []bool{true, false} { // set directly before the submit, or between submit and failure
			holdCase{}.prepare(t, u)
			if before {
				setBlock(t, true)
			}
			r := submit(t)
			if !before {
				assert.Equal(t, []string{held}, holdsOf(t, u.ID))
				setBlock(t, true)
			}
			assert.Equal(t, []string{independent}, holdsOf(t, u.ID))
			failDue(t, u)
			require.Equal(t, failed, adminflagtest.Requests(t, u.ID)[0].State)
			assert.True(t, blockedNow(), "after the failure")
			cancel(t, r)
			assert.True(t, blockedNow(), "after the cancel")
		}
		setBlock(t, false)
	})

	t.Run("an unknown owner stays unknown", func(t *testing.T) {
		for _, oldFirst := range []bool{true, false} {
			old := holdCase{blocked: true, requests: [][2]string{{pending, unknown}}}.prepare(t, u)[0] // a request of an older build
			failDue(t, u)
			retry := submit(t)
			failDue(t, u)
			for range 2 { // a second start finds nothing to do
				require.NoError(t, slithub_erasure.RunDue(t.Context(), user_model.NewGhostUser()))
				assert.Equal(t, []string{unknown, unknown}, holdsOf(t, u.ID))
				assert.True(t, blockedNow())
			}
			order := []*slithub_erasure_model.Request{old, retry}
			if !oldFirst {
				order[0], order[1] = retry, old
			}
			for _, r := range order {
				cancel(t, r)
				assert.Equal(t, []string{unknown, unknown}, holdsOf(t, u.ID))
				assert.True(t, blockedNow())
			}
			setBlock(t, false)
			assert.Equal(t, []string{ended, ended}, holdsOf(t, u.ID))
			assert.False(t, blockedNow())
		}
	})

	t.Run("an error releases nothing", func(t *testing.T) {
		holdCase{}.prepare(t, u)
		r := submit(t)
		before := adminflagtest.Read(t, u.ID)

		// an ended context; outside a transaction, because the statements of an open one do not read it
		ctx, stop := context.WithCancel(t.Context())
		stop()
		row := *r
		require.Error(t, adminflag.EndRequestHold(ctx, &row, adminflagtest.Reload(t, u.ID)))
		adminflagtest.Unchanged(t, u.ID, before, "an ended context")

		if setting.Database.Type.IsPostgreSQL() { // a connection that closes between the two writes
			require.Error(t, locked(t.Context(), u.ID, func(ctx context.Context, u *user_model.User) error {
				if ok, err := slithub_erasure_model.MoveState(ctx, r.ID, pending, cancelled); err != nil || !ok {
					t.Errorf("state not changed: %v %v", ok, err)
				}
				_, _ = db.GetEngine(ctx).Exec("SELECT pg_terminate_backend(pg_backend_pid())")
				row := *r
				return adminflag.EndRequestHold(ctx, &row, u)
			}))
			adminflagtest.Unchanged(t, u.ID, before, "a closed connection")
		}
		assert.True(t, blockedNow())
		cancel(t, r)
		assert.False(t, blockedNow(), "the held block ends with a cancel that works")
	})
}

// shownState is what an event must show about the account, read from the rows.
func shownState(t *testing.T, id int64) map[string]any {
	t.Helper()
	holds := map[string]any{}
	for _, r := range adminflagtest.Requests(t, id) {
		hold := r.LoginHold
		if hold == unknown {
			hold = "unknown"
		}
		holds[strconv.FormatInt(r.ID, 10)] = hold
	}
	state := map[string]any{"prohibit_login": adminflagtest.Reload(t, id).ProhibitLogin, "login_holds": holds}
	m, err := slithub_scim_model.Get(t.Context(), slithub_scim_model.KindUser, id)
	require.NoError(t, err)
	if m != nil && m.DeprovisionedUnix > 0 {
		state["scim_prior_prohibit_login"] = m.PriorProhibitLogin
	}
	return state
}

// decided is every row that a decision can write, without the time of the last write. Compare it with DeepEqual, so no
// hash reaches the output.
func decided(t *testing.T, id int64) []any {
	t.Helper()
	u := adminflagtest.Reload(t, id)
	u.UpdatedUnix = 0
	m, err := slithub_scim_model.Get(t.Context(), slithub_scim_model.KindUser, id)
	require.NoError(t, err)
	require.NotNil(t, m)
	m.UpdatedUnix = 0
	return []any{u, adminflagtest.Requests(t, id), m}
}

func blockOption(blocked bool) *user_service.UpdateAuthOptions {
	return &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(blocked)}
}

// TestBlockDecisionAudited (X17f 4.6): a decision about the sign-in block that changes something gives one event with
// the stored state before and after it; every other call gives none.
func TestBlockDecisionAudited(t *testing.T) {
	adminflagtest.Reset(t)
	doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "decided-user", false)
	ctx, _ := contexttest.MockContext(t, "POST /-/admin/users/edit")
	ctx.Data[middleware.ContextDataKeySignedUser] = doer

	for _, c := range []struct {
		name string
		holdCase
		to bool // the decision
	}{
		{"open to blocked", holdCase{}, true},
		{"blocked to open", holdCase{blocked: true}, false},
		{"true over true with a held request", holdCase{blocked: true, requests: [][2]string{{failed, held}}}, true},
		{"true over true with a request of unknown owner", holdCase{blocked: true, requests: [][2]string{{pending, unknown}}}, true},
		{"true over true with a cancelled request of unknown owner", holdCase{blocked: true, requests: [][2]string{{cancelled, unknown}, {done, held}}}, true},
		{"deprovisioned, to blocked", holdCase{blocked: true, deprovision: true}, true},
		{"deprovisioned, to open", holdCase{blocked: true, deprovision: true, priorBlock: true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			adminflagtest.SetCols(t, u.ID, &user_model.User{ProhibitLogin: !c.blocked}, "prohibit_login")
			stale := adminflagtest.Reload(t, u.ID) // loaded before the block changed
			c.prepare(t, u)
			seen := len(adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet))

			before := shownState(t, u.ID)
			require.NoError(t, user_service.UpdateAuth(ctx, stale, blockOption(c.to)))
			after := shownState(t, u.ID)
			require.NotEqual(t, before, after)
			assert.Equal(t, c.to, adminflagtest.Reload(t, u.ID).ProhibitLogin)

			list := adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet)
			require.Len(t, list, seen+1)
			e := list[seen]
			assert.Equal(t, doer.ID, e.ActorID)
			assert.Equal(t, audit_model.ScopeUser, e.ScopeType)
			assert.Equal(t, u.ID, e.ScopeID)
			assert.Equal(t, map[string]any{"before": before, "after": after}, audit_model.DecodeMetadata(e.Metadata))
			_, shown := after["scim_prior_prohibit_login"]
			assert.Equal(t, c.deprovision, shown, "the stored prior value only while deprovisioned")

			rows := decided(t, u.ID)
			for what, opts := range map[string]*user_service.UpdateAuthOptions{
				"the same decision": blockOption(c.to),
				"an absent option":  {MustChangePassword: optional.Some(false)},
				"no option":         {},
			} {
				require.NoError(t, user_service.UpdateAuth(ctx, adminflagtest.Reload(t, u.ID), opts), what)
				assert.True(t, reflect.DeepEqual(rows, decided(t, u.ID)), "%s changed a row", what)
				assert.Len(t, adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet), seen+1, what)
			}
		})
	}
}

// TestBlockDecisionFailsClosed (X17f 4.6): a decision whose event cannot be written changes nothing.
func TestBlockDecisionFailsClosed(t *testing.T) {
	for _, to := range []bool{true, false} {
		t.Run("to "+strconv.FormatBool(to), func(t *testing.T) {
			adminflagtest.Reset(t)
			u := adminflagtest.Account(t, "decided-user", false)
			holdCase{blocked: !to, deprovision: true, priorBlock: !to, requests: [][2]string{{failed, held}, {pending, unknown}, {cancelled, unknown}}}.prepare(t, u)
			before, rows := adminflagtest.Read(t, u.ID), decided(t, u.ID)

			repair := adminflagtest.BreakAudit(t)
			require.Error(t, user_service.UpdateAuth(t.Context(), adminflagtest.Reload(t, u.ID), blockOption(to)))
			adminflagtest.Unchanged(t, u.ID, before, "a decision without an event")
			assert.True(t, reflect.DeepEqual(rows, decided(t, u.ID)), "a decision without an event changed a row")

			repair()
			require.NoError(t, user_service.UpdateAuth(t.Context(), adminflagtest.Reload(t, u.ID), blockOption(to)))
			assert.Equal(t, to, adminflagtest.Reload(t, u.ID).ProhibitLogin)
			assert.Len(t, adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet), 1)
		})
	}
}
