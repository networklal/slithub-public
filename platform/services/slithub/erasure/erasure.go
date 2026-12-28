// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package erasure is the account deletion and personal-data erasure flow of contract C2 (NFR-020) and
// the self-service deletion of BR-IAM-06-034: one service used by the upstream delete paths, the slithub
// REST routes, the administrator pages and the cron task.
package erasure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	erasure_model "gitea.dev/models/slithub/erasure"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_collab "gitea.dev/services/slithub/collab"
	user_service "gitea.dev/services/user"
	websocket_service "gitea.dev/services/websocket"
)

var (
	ActionSubmit   = audit_model.Define("erasure_submit", "Submitted an account deletion or erasure request.")
	ActionComplete = audit_model.Define("erasure_complete", "Completed an account deletion or erasure request.")
	ActionFail     = audit_model.Define("erasure_fail", "An account deletion or erasure request failed.")
	ActionCancel   = audit_model.Define("erasure_cancel", "Cancelled an account deletion or erasure request.")
)

const originalHostMax = 255 // width of slithub_erasure.original_host VARCHAR(255) (A-50)

// deleteUser is swapped by tests to inject a failure.
var deleteUser = user_service.DeleteUser

// recordSubmit is the last write of an admission.
var recordSubmit = slithub_audit.RecordTx // swapped by tests

// Kept is the fixed list of what an erasure does not change (C2 section 5).
var Kept = []string{"git_history", "backups_until_expiry", "webhook_deliveries_until_cleanup", "sessions_until_expiry", "mail_already_sent", "application_logs", "own_audit_labels"}

// Refusal is a Submit or Cancel refusal: its text is shown as is, its status is the REST answer.
type Refusal struct {
	Status int
	Rule   string
	Text   string
	Bare   error // the upstream error value of checks 7 to 10
}

func (r *Refusal) Error() string { return r.Text }
func (r *Refusal) Unwrap() error { return r.Bare }

func refuse(status int, rule, msg string) *Refusal {
	return &Refusal{Status: status, Rule: rule, Text: "rule " + rule + ": " + msg}
}

func refuseBare(rule string, bare error) *Refusal {
	r := refuse(http.StatusUnprocessableEntity, rule, bare.Error())
	r.Bare = bare
	return r
}

var errUserNotFound = &Refusal{Status: http.StatusNotFound, Text: "user not found"}

// ErrRequestNotFound answers an unknown request ID.
var ErrRequestNotFound = &Refusal{Status: http.StatusNotFound, Text: "erasure request not found"}

// IsRefusal reports whether err is a slithub refusal (rules with a "rule <name>:" text, or not found).
func IsRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

// RefusalStatus is the REST status of a refusal: 404, 409 for rules pending and state, else 422.
func RefusalStatus(err error) int {
	var r *Refusal
	if errors.As(err, &r) && r.Status != 0 {
		return r.Status
	}
	return http.StatusUnprocessableEntity
}

// bareOrRefusal gives the upstream routes the bare upstream type of checks 7 to 10 (C2 4.1).
func bareOrRefusal(err error) error {
	var r *Refusal
	if errors.As(err, &r) && r.Bare != nil {
		return r.Bare
	}
	return err
}

// SubmitOptions is a request of the slithub REST route or page.
type SubmitOptions struct {
	Kind                string
	UserID              int64
	Imported            bool
	ServiceType         string
	OriginalHost        string
	OriginalAuthorID    int64
	DeleteContributions bool
}

// SelfGraceDays is erasure.self_grace_days, read at each use.
func SelfGraceDays(_ context.Context) int64 {
	return registry.Int(registry.KeyErasureSelfGraceDays, registry.Scope{Kind: registry.ScopeInstance})
}

func serviceTypeByName(name string) (structs.GitServiceType, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for t := structs.GitServiceType(1); t < 64; t++ {
		if n := t.Name(); n != "" && n == name {
			return t, true
		}
	}
	return 0, false
}

func eventsNameUser(ctx context.Context, id int64) (bool, error) {
	return db.GetEngine(ctx).Where("actor_id = ? OR impersonator_id = ? OR (scope_type = ? AND scope_id = ?)", id, id, audit_model.ScopeUser, id).Exist(new(audit_model.Event))
}

// soleOwnerOrgs counts the organisations whose owner team holds the user and nobody else.
func soleOwnerOrgs(ctx context.Context, uid int64) (int64, error) {
	var teamIDs []int64
	if err := db.GetEngine(ctx).Table("team").Join("INNER", "team_user", "team_user.team_id = team.id").
		Where("team_user.uid = ? AND team.lower_name = ?", uid, strings.ToLower(organization.OwnerTeamName)).Cols("team.id").Find(&teamIDs); err != nil {
		return 0, err
	}
	var n int64
	for _, id := range teamIDs {
		c, err := db.GetEngine(ctx).Table("team_user").Where("team_id = ?", id).Count()
		if err != nil {
			return 0, err
		}
		if c <= 1 {
			n++
		}
	}
	return n, nil
}

// checkAccount runs Submit checks 5 to 10 for an existing account.
func checkAccount(ctx context.Context, u *user_model.User, deleteContributions bool) error {
	if u.ID <= 0 {
		return refuse(http.StatusUnprocessableEntity, "system", "a system user cannot be deleted or erased")
	}
	if u.IsOrganization() {
		return refuse(http.StatusUnprocessableEntity, "organisation", u.Name+" is an organization not a user")
	}
	if err := adminflag.RefuseLastAdmin(ctx, u); user_model.IsErrDeleteLastAdminUser(err) {
		return refuseBare("last_admin", err)
	} else if err != nil {
		return err
	}
	if n, err := soleOwnerOrgs(ctx, u.ID); err != nil {
		return err
	} else if n > 0 {
		return refuseBare("sole_owner", organization.ErrUserHasOrgs{UID: u.ID})
	}
	if deleteContributions {
		return nil
	}
	if n, err := repo_model.CountRepositories(ctx, repo_model.CountRepositoryOptions{OwnerID: u.ID}); err != nil {
		return err
	} else if n > 0 {
		return refuseBare("owns_repos", repo_model.ErrUserOwnRepos{UID: u.ID})
	}
	if has, err := packages_model.HasOwnerPackages(ctx, u.ID); err != nil {
		return err
	} else if has {
		return refuseBare("owns_packages", packages_model.ErrUserOwnPackages{UID: u.ID})
	}
	return nil
}

type submitArgs struct {
	doer                *user_model.User
	kind                string
	userID              int64
	user                *user_model.User // nil for an imported subject or a deleted account; admit replaces it by a fresh read
	imported            bool
	serviceType         structs.GitServiceType
	originalHost        string
	originalAuthorID    int64
	deleteContributions bool
	selfService         bool
	runNow              bool // insert running (the upstream synchronous paths)
	takeOver            bool // take over the organisations the account owns alone (administrator purge)
	graceDays           int64
}

// prepare runs the Submit checks for the slithub REST route and page (admin) and resolves the subject.
func prepareAdmin(ctx context.Context, doer *user_model.User, opts SubmitOptions) (*submitArgs, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	if opts.Kind != erasure_model.KindDelete && opts.Kind != erasure_model.KindErase {
		return nil, refuse(http.StatusUnprocessableEntity, "kind", "kind is delete or erase")
	}
	if opts.Imported == (opts.UserID != 0) {
		return nil, refuse(http.StatusUnprocessableEntity, "subject", "give user_id or imported")
	}
	a := &submitArgs{doer: doer, kind: opts.Kind, deleteContributions: opts.DeleteContributions}
	if opts.Imported {
		if opts.Kind != erasure_model.KindErase {
			return nil, refuse(http.StatusUnprocessableEntity, "kind", "an imported identity can only be erased")
		}
		t, ok := serviceTypeByName(opts.ServiceType)
		host := strings.ToLower(strings.TrimSpace(opts.OriginalHost))
		if !ok || opts.OriginalAuthorID <= 0 || host == "" || strings.ContainsAny(host, "/ \t") {
			return nil, refuse(http.StatusUnprocessableEntity, "subject", "an imported identity needs service_type, original_author_id above 0 and original_host")
		}
		if len(host) > originalHostMax {
			return nil, refuse(http.StatusUnprocessableEntity, "subject", "original_host is longer than 255 characters")
		}
		a.imported, a.serviceType, a.originalHost, a.originalAuthorID = true, t, host, opts.OriginalAuthorID
		return a, nil
	}
	a.userID = opts.UserID
	if opts.UserID > 0 {
		u, err := user_model.GetUserByID(ctx, opts.UserID)
		if err != nil && !user_model.IsErrUserNotExist(err) {
			return nil, err
		}
		if u == nil {
			if named, err := eventsNameUser(ctx, opts.UserID); err != nil {
				return nil, err
			} else if !named {
				return nil, errUserNotFound
			}
		}
		a.user = u
	}
	if opts.UserID == doer.ID {
		return nil, refuse(http.StatusUnprocessableEntity, "self", "you cannot delete yourself")
	}
	return a, nil
}

// checkCommon runs checks 4 to 10.
func checkCommon(ctx context.Context, a *submitArgs) error {
	if a.userID > 0 {
		if open, err := erasure_model.HasOpen(ctx, a.userID); err != nil {
			return err
		} else if open {
			return refuse(http.StatusConflict, "pending", "a request for this user is already open")
		}
	}
	if a.userID <= 0 {
		return refuse(http.StatusUnprocessableEntity, "system", "a system user cannot be deleted or erased")
	}
	if a.user != nil {
		return checkAccount(ctx, a.user, a.deleteContributions)
	}
	return nil
}

// Submit records a request of the slithub REST route or page in state pending; the cron task runs it.
func Submit(ctx context.Context, doer *user_model.User, opts SubmitOptions) (*erasure_model.Request, error) {
	a, err := prepareAdmin(ctx, doer, opts)
	if err != nil {
		return nil, err
	}
	ids, err := placeholderAccounts(ctx, a) // read before any transaction
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return insert(ctx, a)
	}
	var out *erasure_model.Request
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := adminflag.Lock(ctx); err != nil { // first: this order is for PostgreSQL; the lock does nothing on SQLite
			return err
		}
		// every account row before the first audit event takes the chain head (X17f 2, A-224); userID is 0 if imported
		for _, id := range append(ids, a.userID) {
			if err := adminflag.LockTarget(ctx, &user_model.User{ID: id}); err != nil && !user_model.IsErrUserNotExist(err) {
				return err
			}
		}
		// the placeholders get the lower IDs, so RunDue ends them before the request of the person
		for _, id := range ids {
			u, err := user_model.GetUserByID(ctx, id)
			if user_model.IsErrUserNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			if open, err := erasure_model.HasOpen(ctx, id); err != nil {
				return err
			} else if open {
				continue
			}
			if _, err := insert(ctx, &submitArgs{doer: a.doer, kind: erasure_model.KindErase, userID: id, user: u}); err != nil {
				return err
			}
		}
		out, err = insert(ctx, a)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// placeholderAccounts are the accounts that still carry the name of the subject (contract W19-CLEAN part A).
func placeholderAccounts(ctx context.Context, a *submitArgs) ([]int64, error) {
	switch {
	case a.imported:
		return slithub_placeholder_model.AccountsOf(ctx, a.serviceType.Name(), a.originalHost, a.originalAuthorID)
	case a.kind == erasure_model.KindErase && a.user != nil && a.user.IsIndividual():
		return slithub_placeholder_model.AccountsAcceptedBy(ctx, a.user.ID)
	}
	return nil, nil
}

// SubmitDelete is the upstream administrator delete (API and page): it records the request and runs it at once.
// Checks 7 to 10 return the bare upstream error so the upstream switches answer as before.
func SubmitDelete(ctx context.Context, doer, u *user_model.User, deleteContributions bool) error {
	return submitDelete(ctx, doer, u, deleteContributions, false)
}

// SubmitAdminDelete is SubmitDelete of the two administrator handlers: a purge first gives doer the organisations
// that u owns alone, in the transaction of the admission (BR-ORG-02-004 #2).
func SubmitAdminDelete(ctx context.Context, doer, u *user_model.User, purge bool) error {
	return submitDelete(ctx, doer, u, purge, purge)
}

func submitDelete(ctx context.Context, doer, u *user_model.User, deleteContributions, takeOver bool) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	if u.ID == doer.ID {
		return refuse(http.StatusUnprocessableEntity, "self", "you cannot delete yourself")
	}
	a := &submitArgs{doer: doer, kind: erasure_model.KindDelete, userID: u.ID, user: u, deleteContributions: deleteContributions, runNow: true, takeOver: takeOver}
	r, err := insert(ctx, a)
	if err != nil {
		return bareOrRefusal(err)
	}
	return run(ctx, doer, r)
}

// SubmitSelf is the self-service deletion (BR-IAM-06-034): checks 4 to 10 for the doer; with
// erasure.self_grace_days 0 it runs at once, else the request waits that many days with sign-in blocked.
func SubmitSelf(ctx context.Context, doer *user_model.User, deleteContributions bool) (*erasure_model.Request, error) {
	if doer == nil || doer.ID <= 0 {
		return nil, util.ErrPermissionDenied
	}
	days := SelfGraceDays(ctx)
	a := &submitArgs{doer: doer, kind: erasure_model.KindDelete, userID: doer.ID, user: doer, deleteContributions: deleteContributions, selfService: true, runNow: days == 0, graceDays: days}
	r, err := insert(ctx, a)
	if err != nil || !a.runNow {
		return r, bareOrRefusal(err)
	}
	if err := run(ctx, doer, r); err != nil {
		return r, err
	}
	return erasure_model.GetByID(ctx, r.ID)
}

func scopeOf(r *erasure_model.Request, u *user_model.User) audit_model.EntityRef {
	if r.SubjectType == erasure_model.SubjectImported {
		return audit_model.EntityRef{Type: audit_model.ScopeSystem, Name: r.Pseudonym()}
	}
	name := r.Pseudonym()
	if r.Kind == erasure_model.KindDelete && u != nil {
		name = u.Name
	}
	return audit_model.EntityRef{Type: audit_model.ScopeUser, ID: r.UserID, Name: name}
}

func rfc3339(t timeutil.TimeStamp) string { return t.AsTime().UTC().Format(time.RFC3339) }

// admit is the first half of the admission, inside its transaction: it takes the locks, reads the acting administrator
// and the account again, takes over the organisations and runs the checks (contract X17f 4.4). It replaces a.user.
func admit(ctx context.Context, a *submitArgs) error {
	if err := adminflag.Lock(ctx); err != nil {
		return err
	}
	actor := a.doer
	if !a.selfService {
		var err error
		if actor, err = adminflag.FreshActor(ctx, a.doer); errors.Is(err, adminflag.ErrActor) {
			return refuse(http.StatusForbidden, "actor", "only a site administrator may delete an account")
		} else if err != nil {
			return err
		}
	}
	if a.imported {
		return nil
	}
	if a.user != nil && a.user.ID > 0 { // checkCommon refuses a system user
		err := adminflag.LockTarget(ctx, &user_model.User{ID: a.user.ID})
		if err == nil {
			a.user, err = user_model.GetUserByID(ctx, a.user.ID)
		}
		if user_model.IsErrUserNotExist(err) {
			return errUserNotFound
		} else if err != nil {
			return err
		}
	}
	if a.takeOver {
		if err := slithub_collab.TakeOverSoleOwnedOrgs(ctx, actor, a.user, true); err != nil {
			return err
		}
	}
	return checkCommon(ctx, a)
}

// insert is the one admission of Submit, SubmitDelete, SubmitAdminDelete and SubmitSelf: all of it or nothing.
func insert(ctx context.Context, a *submitArgs) (*erasure_model.Request, error) {
	now := timeutil.TimeStampNow()
	r := &erasure_model.Request{
		Kind: a.kind, SubjectType: erasure_model.SubjectUser, UserID: a.userID,
		DeleteContributions: a.deleteContributions, SelfService: a.selfService, State: erasure_model.StatePending,
		RequestedBy: a.doer.ID, RequestedUnix: now, DueUnix: now + timeutil.TimeStamp(a.graceDays*24*3600),
	}
	if a.imported {
		r.SubjectType, r.UserID, r.ServiceType, r.OriginalHost, r.OriginalAuthorID = erasure_model.SubjectImported, 0, int(a.serviceType), a.originalHost, a.originalAuthorID
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := admit(ctx, a); err != nil {
			return err
		}
		r.LoginHold = erasure_model.HoldEnded
		var holds map[string]string
		if u := a.user; u != nil {
			r.PriorProhibitLogin, r.PriorIsActive, r.PriorIsAdmin, r.PriorIsRestricted, r.PriorMaxRepoCreation = u.ProhibitLogin, u.IsActive, u.IsAdmin, u.IsRestricted, u.MaxRepoCreation
			var err error
			if holds, err = adminflag.LoginHolds(ctx, u.ID); err != nil {
				return err
			}
			if r.LoginHold, err = adminflag.HoldForRequest(ctx, u); err != nil {
				return err
			}
		}
		rep := &erasure_model.Report{}
		if a.runNow {
			c, err := counts(ctx, r.UserID)
			if err != nil {
				return err
			}
			rep.Start = c
			r.State, r.StartedUnix = erasure_model.StateRunning, now
		}
		r.SetReport(rep)
		if err := erasure_model.Insert(ctx, r); err != nil {
			return err
		}
		before := map[string]any{"state": nil}
		after := map[string]any{"state": r.State, "kind": r.Kind, "delete_contributions": r.DeleteContributions, "due": rfc3339(r.DueUnix)}
		if a.user != nil {
			before["prohibit_login"], before["login_holds"] = a.user.ProhibitLogin, holds
			after["prohibit_login"] = true
			var err error
			if after["login_holds"], err = adminflag.LoginHolds(ctx, a.user.ID); err != nil {
				return err
			}
			if err := user_model.UpdateUserCols(ctx, &user_model.User{ID: a.user.ID, ProhibitLogin: true}, "prohibit_login"); err != nil {
				return err
			}
		}
		return recordSubmit(ctx, a.doer, ActionSubmit, scopeOf(r, a.user), before, after)
	})
	if err != nil {
		return nil, err
	}
	if a.user != nil {
		websocket_service.PublishLogout(a.user.ID, "")
	}
	return r, nil
}

// Cancel ends a pending or failed request and opens the sign-in when the request held its last block (BR-IAM-06-013
// #3, A-41, contract X17f 4.6); no other flag is written.
func Cancel(ctx context.Context, doer *user_model.User, id int64) (*erasure_model.Request, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	var out *erasure_model.Request
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := adminflag.Lock(ctx); err != nil {
			return err
		}
		if _, err := adminflag.FreshActor(ctx, doer); errors.Is(err, adminflag.ErrActor) { // before anything about the request is answered
			return refuse(http.StatusForbidden, "actor", "only a site administrator may cancel a request")
		} else if err != nil {
			return err
		}
		r, err := erasure_model.GetByID(ctx, id)
		if err != nil {
			return err
		}
		if r == nil {
			return ErrRequestNotFound
		}
		var u *user_model.User
		if r.SubjectType == erasure_model.SubjectUser && r.UserID > 0 {
			err := adminflag.LockTarget(ctx, &user_model.User{ID: r.UserID})
			if err == nil {
				u, err = user_model.GetUserByID(ctx, r.UserID)
			}
			if err != nil && !user_model.IsErrUserNotExist(err) {
				return err
			}
			if r, err = erasure_model.GetByID(ctx, id); err != nil { // as it is after the wait for the account
				return err
			} else if r == nil {
				return ErrRequestNotFound
			}
		}
		if r.State != erasure_model.StatePending && r.State != erasure_model.StateFailed {
			return refuse(http.StatusConflict, "state", "only a pending or failed request can be cancelled")
		}
		rep, err := r.ParseReport()
		if err != nil {
			return fmt.Errorf("erasure %d: the stored report is unreadable: %w", r.ID, err)
		}
		for _, s := range rep.Irreversible {
			if s.Step == "account_deleted" {
				return refuse(http.StatusConflict, "state", "the account is already deleted; submit the request again")
			}
		}
		if ok, err := erasure_model.MoveState(ctx, r.ID, r.State, erasure_model.StateCancelled); err != nil {
			return err
		} else if !ok { // claimed meanwhile
			return refuse(http.StatusConflict, "state", "only a pending or failed request can be cancelled")
		}
		before := map[string]any{"state": r.State}
		after := map[string]any{"state": erasure_model.StateCancelled}
		r.State, r.CompletedUnix = erasure_model.StateCancelled, timeutil.TimeStampNow()
		if u != nil {
			before["prohibit_login"], before["is_active"], before["is_admin"], before["is_restricted"], before["max_repo_creation"] = u.ProhibitLogin, u.IsActive, u.IsAdmin, u.IsRestricted, u.MaxRepoCreation
			if before["login_holds"], err = adminflag.LoginHolds(ctx, u.ID); err != nil {
				return err
			}
			rep.PasswordResetRequired = u.Passwd == ""
		}
		if err := adminflag.EndRequestHold(ctx, r, u); err != nil {
			return err
		}
		if u != nil {
			after["prohibit_login"] = u.ProhibitLogin
			if after["login_holds"], err = adminflag.LoginHolds(ctx, u.ID); err != nil {
				return err
			}
		}
		r.SetReport(rep)
		if err := erasure_model.UpdateCols(ctx, r, "completed_unix", "report"); err != nil {
			return err
		}
		out = r
		return slithub_audit.RecordTx(ctx, doer, ActionCancel, scopeOf(r, u), before, after)
	})
	return out, err
}

// Get returns one request; site administrators only.
func Get(ctx context.Context, doer *user_model.User, id int64) (*erasure_model.Request, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	r, err := erasure_model.GetByID(ctx, id)
	if err == nil && r == nil {
		err = ErrRequestNotFound
	}
	return r, err
}

// List returns the requests newest first; site administrators only.
func List(ctx context.Context, doer *user_model.User, opts db.ListOptions) ([]*erasure_model.Request, int64, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, 0, util.ErrPermissionDenied
	}
	return erasure_model.List(ctx, opts)
}

// ToAPI converts a request to its REST form.
func ToAPI(r *erasure_model.Request) *structs.SlithubErasure {
	t := func(ts timeutil.TimeStamp) *time.Time {
		if ts == 0 {
			return nil
		}
		v := ts.AsTime().UTC()
		return &v
	}
	rep := r.GetReport()
	irr := make([]structs.SlithubErasureStep, len(rep.Irreversible))
	for i, s := range rep.Irreversible {
		irr[i] = structs.SlithubErasureStep{Step: s.Step, Count: s.Count}
	}
	return &structs.SlithubErasure{
		ID: r.ID, Kind: r.Kind, SubjectType: r.SubjectType, UserID: r.UserID, Pseudonym: r.Pseudonym(), State: r.State,
		DeleteContributions: r.DeleteContributions, SelfService: r.SelfService, RequestedBy: r.RequestedBy,
		RequestedAt: t(r.RequestedUnix), DueAt: t(r.DueUnix), CompletedAt: t(r.CompletedUnix), Failure: r.Failure,
		Report: structs.SlithubErasureReport{
			AccountDeleted: rep.AccountDeleted, IssuesDeleted: rep.IssuesDeleted, AuditEventsPseudonymised: rep.AuditEventsPseudonymised,
			ImportedRowsPseudonymised: rep.ImportedRowsPseudonymised, TrackedTimesRemoved: rep.TrackedTimesRemoved, EmailsMapped: rep.EmailsMapped,
			TokensLinkedOnly: rep.TokensLinkedOnly, Cleaners: rep.Cleaners, Irreversible: irr, PasswordResetRequired: rep.PasswordResetRequired, Warnings: rep.Warnings,
		},
		Kept: Kept,
	}
}
