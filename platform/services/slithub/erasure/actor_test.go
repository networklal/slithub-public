// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure_test // the token service imports erasure

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/organization"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	slithub_token "gitea.dev/services/slithub/token"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdmissionActor (X17f 4.4 step 1): the acting administrator is judged by the committed account, and the paths
// that never take over stay as they are.
func TestAdmissionActor(t *testing.T) {
	admit := func(ctx context.Context, doer, u *user_model.User) error {
		_, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID, DeleteContributions: true})
		return err
	}
	newServiceAccount := func(t *testing.T, doer *user_model.User) *user_model.User {
		t.Helper()
		sa, err := slithub_token.CreateServiceAccount(t.Context(), doer, slithub_token.CreateServiceAccountOptions{Name: "x17f-service", Level: serviceaccount.LevelInstance})
		require.NoError(t, err)
		return sa
	}

	for _, end := range []struct {
		name   string
		change func(ctx context.Context, doer, other *user_model.User) error
		events map[string]int64
	}{
		{"demoted", func(ctx context.Context, doer, _ *user_model.User) error { return adminflagtest.Demote(ctx, doer) }, map[string]int64{"user_demote": 1, "user:status:admin": 1}},
		{"blocked by a request", func(ctx context.Context, doer, other *user_model.User) error { return admit(ctx, other, doer) }, map[string]int64{"erasure_submit": 1}},
		{"made inactive", func(ctx context.Context, doer, _ *user_model.User) error { return adminflagtest.Deactivate(ctx, doer) }, nil},
	} {
		for _, a := range []struct {
			name string
			call func(ctx context.Context, doer, u *user_model.User) error
		}{
			{"Submit", admit},
			{"SubmitDelete", func(ctx context.Context, doer, u *user_model.User) error {
				return slithub_erasure.SubmitDelete(ctx, doer, u, true)
			}},
			{"SubmitAdminDelete", func(ctx context.Context, doer, u *user_model.User) error {
				return slithub_erasure.SubmitAdminDelete(ctx, doer, u, true)
			}},
		} {
			t.Run(a.name+", "+end.name, func(t *testing.T) {
				adminflagtest.Reset(t)
				doer, other, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "other", true), adminflagtest.Account(t, "target", false)
				_, org := adminflagtest.Own(t, u)
				before, committed := adminflagtest.Read(t, u.ID), adminflagtest.Copy(doer)
				err := adminflagtest.Behind(t, func(ctx context.Context) error { return end.change(ctx, committed, other) },
					func() error { return a.call(t.Context(), doer, u) })
				require.True(t, slithub_erasure.IsRefusal(err), "%v", err)
				assert.Equal(t, http.StatusForbidden, slithub_erasure.RefusalStatus(err))
				adminflagtest.Unchanged(t, u.ID, before, "a refused admission")
				owner, err := organization.IsOrganizationOwner(t.Context(), org.ID, doer.ID)
				require.NoError(t, err)
				assert.False(t, owner)
				adminflagtest.Events(t, end.events)
			})
		}

		t.Run("DeleteServiceAccount, "+end.name, func(t *testing.T) {
			adminflagtest.Reset(t)
			doer, other := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "other", true)
			sa, committed := newServiceAccount(t, doer), adminflagtest.Copy(doer)
			err := adminflagtest.Behind(t, func(ctx context.Context) error { return end.change(ctx, committed, other) },
				func() error { return slithub_token.DeleteServiceAccount(t.Context(), doer, sa, false) })
			require.True(t, slithub_erasure.IsRefusal(err), "%v", err)
			assert.Equal(t, http.StatusForbidden, slithub_erasure.RefusalStatus(err))
			assert.False(t, adminflagtest.Gone(t, sa.ID))
			assert.Empty(t, adminflagtest.Requests(t, sa.ID))
		})
	}

	t.Run("as before", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "myself", false)
		_, err := slithub_erasure.SubmitSelf(t.Context(), u, false)
		require.NoError(t, err, "an account that is no administrator deletes itself")
		assert.True(t, adminflagtest.Gone(t, u.ID))
		sa := newServiceAccount(t, doer)
		require.NoError(t, slithub_token.DeleteServiceAccount(t.Context(), doer, sa, false))
		assert.True(t, adminflagtest.Gone(t, sa.ID))
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 2, "erasure_complete": 2, "user:delete": 2})
	})
}

// TestCancelActor (X17f 4.5): a cancel is judged by the committed account of the acting administrator before it says
// anything about the request.
func TestCancelActor(t *testing.T) {
	ctx := t.Context()
	// start makes two administrators and a request that blocks u
	start := func(t *testing.T) (doer, other, u *user_model.User, r *erasure_model.Request) {
		t.Helper()
		adminflagtest.Reset(t)
		doer, other, u = adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "other", true), adminflagtest.Account(t, "target", false)
		r, err := slithub_erasure.Submit(ctx, other, slithub_erasure.SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		return doer, other, u, r
	}
	cancel := func(doer *user_model.User, id int64) error {
		_, err := slithub_erasure.Cancel(ctx, doer, id)
		return err
	}

	for _, end := range []struct {
		name   string
		change func(ctx context.Context, doer, other *user_model.User) error
		events map[string]int64
	}{
		{"demoted", func(ctx context.Context, doer, _ *user_model.User) error { return adminflagtest.Demote(ctx, doer) }, map[string]int64{"erasure_submit": 1, "user_demote": 1, "user:status:admin": 1}},
		{"blocked by a request", func(ctx context.Context, doer, other *user_model.User) error {
			_, err := slithub_erasure.Submit(ctx, other, slithub_erasure.SubmitOptions{Kind: erasure_model.KindDelete, UserID: doer.ID})
			return err
		}, map[string]int64{"erasure_submit": 2}},
		{"made inactive", func(ctx context.Context, doer, _ *user_model.User) error { return adminflagtest.Deactivate(ctx, doer) }, map[string]int64{"erasure_submit": 1}},
		{"deleted", func(ctx context.Context, doer, _ *user_model.User) error {
			return user_service.DeleteUser(ctx, doer, true)
		}, map[string]int64{"erasure_submit": 1, "user:delete": 1}},
	} {
		for what, offset := range map[string]int64{"a request": 0, "an unknown request": 1000} {
			t.Run(end.name+", "+what, func(t *testing.T) {
				doer, other, u, r := start(t)
				before, committed := adminflagtest.Read(t, u.ID), adminflagtest.Copy(doer)
				err := adminflagtest.Behind(t, func(ctx context.Context) error { return end.change(ctx, committed, other) },
					func() error { return cancel(doer, r.ID+offset) })
				require.True(t, slithub_erasure.IsRefusal(err), "%v", err)
				assert.Equal(t, http.StatusForbidden, slithub_erasure.RefusalStatus(err))
				assert.ErrorContains(t, err, "rule actor:")
				adminflagtest.Unchanged(t, u.ID, before, "a refused cancel")
				adminflagtest.Events(t, end.events)
			})
		}
	}

	t.Run("still an administrator", func(t *testing.T) {
		doer, _, u, r := start(t)
		require.NoError(t, adminflagtest.Behind(t, nil, func() error { return cancel(doer, r.ID) }))
		assert.False(t, adminflagtest.Reload(t, u.ID).ProhibitLogin)
		list := adminflagtest.EventsOf(t, slithub_erasure.ActionCancel)
		require.Len(t, list, 1)
		assert.Equal(t, doer.ID, list[0].ActorID)
		shown := audit_model.DecodeMetadata(list[0].Metadata)
		id := strconv.FormatInt(r.ID, 10)
		assert.Equal(t, map[string]any{id: erasure_model.HoldHeld}, shown["before"].(map[string]any)["login_holds"])
		assert.Equal(t, map[string]any{id: erasure_model.HoldEnded}, shown["after"].(map[string]any)["login_holds"])
	})

	t.Run("the event cannot be written", func(t *testing.T) {
		doer, _, u, r := start(t)
		before := adminflagtest.Read(t, u.ID)
		repair := adminflagtest.BreakAudit(t)
		err := cancel(doer, r.ID)
		repair()
		require.Error(t, err)
		assert.False(t, slithub_erasure.IsRefusal(err), "%v", err)
		adminflagtest.Unchanged(t, u.ID, before, "a cancel without its event")
		adminflagtest.Events(t, map[string]int64{"erasure_submit": 1})
	})
}
