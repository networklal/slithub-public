// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag

import (
	"context"
	"reflect"
	"strconv"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// This file is the only service code that decides who holds a sign-in block, in login_hold (contract X17f 4.6).
// Outside it are the start value of a request without an account (services/slithub/erasure), the values of the
// migration and the conditions of models/slithub/erasure.
// Every function needs LockTarget before it in the same transaction, and a u that was read after that lock.
// The last part is the event of a purge (4.3). It shows the block and decides nothing.

// ActionProhibitLoginSet records a change of the sign-in block or of its owners by an explicit decision.
var ActionProhibitLoginSet = audit_model.Define("user_prohibit_login_set", "Changed the sign-in block of user {scope}.")

// ActionPurgeStart records the disabling write of a purge, also when the deletion fails later.
var ActionPurgeStart = audit_model.Define("user_purge_start", "Disabled user {scope} for deletion.")

// outstanding reports whether a request of the account is known to hold the block, and whether one may hold it
// (unknown owner, a build before X17f).
func outstanding(ctx context.Context, userID int64) (held, unknown bool, err error) {
	list, err := slithub_erasure_model.AccountRequests(ctx, userID)
	for _, r := range list {
		if r.OutstandingHold() {
			held = held || r.LoginHold == slithub_erasure_model.HoldHeld
			unknown = unknown || r.LoginHold == slithub_erasure_model.HoldUnknown
		}
	}
	return held, unknown, err
}

// deprovisioned returns the SCIM mapping of the account while it is deprovisioned, else nil.
func deprovisioned(ctx context.Context, userID int64) (*slithub_scim_model.Mapping, error) {
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, userID)
	if err != nil || m == nil || m.DeprovisionedUnix == 0 {
		return nil, err
	}
	return m, nil
}

// LoginHolds returns login_hold of every deletion request of the account for an audit event: request ID to owner,
// empty without a request.
func LoginHolds(ctx context.Context, userID int64) (map[string]string, error) {
	list, err := slithub_erasure_model.AccountRequests(ctx, userID)
	if err != nil {
		return nil, err
	}
	holds := make(map[string]string, len(list))
	for _, r := range list {
		hold := r.LoginHold
		if hold == slithub_erasure_model.HoldUnknown {
			hold = "unknown"
		}
		holds[strconv.FormatInt(r.ID, 10)] = hold
	}
	return holds, nil
}

// blockState reads what an explicit decision can change: the stored block, its owners and, while the account is
// deprovisioned, the value that a reinstate returns to.
func blockState(ctx context.Context, userID int64) (map[string]any, error) {
	u, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	holds, err := LoginHolds(ctx, userID)
	if err != nil {
		return nil, err
	}
	state := map[string]any{"prohibit_login": u.ProhibitLogin, "login_holds": holds}
	m, err := deprovisioned(ctx, userID)
	if err != nil {
		return nil, err
	}
	if m != nil {
		state["scim_prior_prohibit_login"] = m.PriorProhibitLogin
	}
	return state, nil
}

// SetBlock writes the sign-in block that an administrator decided; the decision ends every other claim on it. A
// decision that changes something is recorded in the same transaction.
func SetBlock(ctx context.Context, u *user_model.User, blocked bool) error {
	before, err := blockState(ctx, u.ID)
	if err != nil {
		return err
	}
	old := u.ProhibitLogin
	u.ProhibitLogin = blocked
	if err := UpdateUserCols(ctx, u, "prohibit_login"); err != nil {
		u.ProhibitLogin = old
		return err
	}
	hold := slithub_erasure_model.HoldEnded
	if blocked {
		hold = slithub_erasure_model.HoldIndependent
	}
	if err := slithub_erasure_model.SetLoginHold(ctx, u.ID, hold); err != nil {
		return err
	}
	m, err := deprovisioned(ctx, u.ID)
	if err != nil {
		return err
	}
	if m != nil {
		m.PriorProhibitLogin = blocked // a later reinstate keeps the decision
		if err := slithub_scim_model.Update(ctx, m, "prior_prohibit_login"); err != nil {
			return err
		}
	}
	after, err := blockState(ctx, u.ID)
	if err != nil || reflect.DeepEqual(before, after) {
		return err
	}
	return slithub_audit.RecordTx(ctx, Doer(ctx), ActionProhibitLoginSet, audit.ScopeFromUser(u), before, after)
}

// HoldForRequest returns the login_hold of a new request, before the request blocks the sign-in of u.
func HoldForRequest(ctx context.Context, u *user_model.User) (string, error) {
	if !u.ProhibitLogin {
		return slithub_erasure_model.HoldHeld, slithub_erasure_model.SetLoginHold(ctx, u.ID, slithub_erasure_model.HoldEnded)
	}
	held, unknown, err := outstanding(ctx, u.ID)
	if err != nil {
		return "", err
	}
	switch {
	case unknown:
		return slithub_erasure_model.HoldUnknown, nil
	case held:
		return slithub_erasure_model.HoldHeld, nil
	}
	m, err := deprovisioned(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if m != nil && !m.PriorProhibitLogin {
		return slithub_erasure_model.HoldHeld, nil
	}
	return slithub_erasure_model.HoldIndependent, nil
}

// EndRequestHold ends the hold of a cancelled request and opens the sign-in of u (nil for a deleted account) when no
// other request and no SCIM deprovision holds it. Only a known hold acts.
func EndRequestHold(ctx context.Context, r *slithub_erasure_model.Request, u *user_model.User) error {
	if r.LoginHold != slithub_erasure_model.HoldHeld {
		return nil
	}
	r.LoginHold = slithub_erasure_model.HoldEnded
	if err := slithub_erasure_model.UpdateCols(ctx, r, "login_hold"); err != nil {
		return err
	}
	if u == nil || !u.ProhibitLogin {
		return nil
	}
	if held, unknown, err := outstanding(ctx, u.ID); err != nil || held || unknown {
		return err
	}
	if m, err := deprovisioned(ctx, u.ID); err != nil || m != nil {
		return err
	}
	u.ProhibitLogin = false
	return UpdateUserCols(ctx, u, "prohibit_login")
}

// PriorForSCIM returns the value a deprovision stores as the sign-in block that was there before it.
func PriorForSCIM(ctx context.Context, u *user_model.User) (bool, error) {
	if !u.ProhibitLogin {
		return false, nil
	}
	held, unknown, err := outstanding(ctx, u.ID)
	return unknown || !held, err
}

// BlockAfterReinstate returns the sign-in block that stays after a reinstate with the stored value prior.
func BlockAfterReinstate(ctx context.Context, u *user_model.User, prior bool) (bool, error) {
	held, unknown, err := outstanding(ctx, u.ID)
	return prior || held || unknown, err
}

// PurgeState reads what the disabling write of a purge changes, for its event, and whether the account has a stored
// password. It never returns the password columns.
func PurgeState(ctx context.Context, userID int64) (state map[string]any, hasPassword bool, err error) {
	u, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	var rows []*slithub_erasure_model.PurgeHold
	if err := db.GetEngine(ctx).Where("user_id = ?", userID).Find(&rows); err != nil {
		return nil, false, err
	}
	holds := make(map[string]int64, len(rows))
	for _, r := range rows {
		holds[strconv.FormatInt(r.ID, 10)] = r.ErasureID
	}
	return map[string]any{
		"is_active": u.IsActive, "is_restricted": u.IsRestricted, "is_admin": u.IsAdmin, "prohibit_login": u.ProhibitLogin,
		"max_repo_creation": u.MaxRepoCreation, "purge_holds": holds,
	}, u.Passwd != "", nil
}

type purgeActorKey struct{}

type purgeActor struct {
	doer        *user_model.User
	requestedBy int64
}

// WithPurgeActor names in ctx who runs the deletion request below it and the user who asked for the deletion.
func WithPurgeActor(ctx context.Context, doer *user_model.User, requestedBy int64) context.Context {
	return context.WithValue(ctx, purgeActorKey{}, purgeActor{doer: doer, requestedBy: requestedBy})
}

// RecordPurge records the disabling write of a purge of u with the two values of PurgeState, in the transaction of
// that write; an error must roll it back. It completes after.
func RecordPurge(ctx context.Context, u *user_model.User, before, after map[string]any, hadPassword bool) error {
	if hadPassword {
		after["password"] = "changed"
	}
	actor, isRequest := ctx.Value(purgeActorKey{}).(purgeActor)
	if isRequest {
		after["requested_by"] = actor.requestedBy
	}
	doer := actor.doer
	if doer == nil {
		doer = audit.DoerFromContext(ctx)
	}
	if doer == nil {
		doer = user_model.NewGhostUser()
	}
	return slithub_audit.RecordTx(ctx, doer, ActionPurgeStart, audit.ScopeFromUser(u), before, after)
}
