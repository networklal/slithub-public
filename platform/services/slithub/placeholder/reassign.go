// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder

import (
	"context"
	"fmt"
	"strconv"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
)

// Audit actions (D12): metadata holds IDs only.
var (
	ActionRequest = audit_model.Define("placeholder_reassignment_request", "Requested the reassignment of a placeholder in {scope}.")
	ActionCancel  = audit_model.Define("placeholder_reassignment_cancel", "Cancelled the reassignment of a placeholder in {scope}.")
	ActionAccept  = audit_model.Define("placeholder_reassignment_accept", "Accepted the reassignment of a placeholder in {scope}.")
	ActionReject  = audit_model.Define("placeholder_reassignment_reject", "Rejected the reassignment of a placeholder in {scope}.")
	ActionReport  = audit_model.Define("placeholder_reassignment_report", "Reported the reassignment of a placeholder in {scope} as unwanted.")
	ActionRevoke  = audit_model.Define("placeholder_reassignment_revoke", "Revoked the reassignment of a placeholder in {scope}.")
)

// OnCompleted runs inside the transaction that completes a reassignment; services/slithub/migimport sets it to apply
// the held memberships. // slithub: BR-MIG-04-015
var OnCompleted func(ctx context.Context, placeholderID, targetID, requestedBy int64) error

// completed runs OnCompleted when it is set. // slithub: BR-MIG-04-015
func completed(ctx context.Context, r *slithub_placeholder_model.Reassignment) error {
	if OnCompleted == nil {
		return nil
	}
	return OnCompleted(ctx, r.PlaceholderID, r.TargetID, r.RequestedBy)
}

const tplMail templates.TplName = "mail/slithub/placeholder_reassignment"

var errNotFound = util.ErrorWrap(util.ErrNotExist, "not found")

// RefuseAccountEdit refuses an administrator's change of, or creation on behalf of, a placeholder (RM-7, RM-8).
func RefuseAccountEdit(u *user_model.User) error {
	if !slithub_placeholder_model.IsAccount(u) {
		return nil
	}
	return util.ErrorWrap(util.ErrUnprocessableContent, "placeholder %s cannot be edited; reassign it from its organisation (rule placeholder_account)", u.Name)
}

// Manages reports whether the organisation has its own placeholders page: a top-level organisation, or one that had
// placeholders before it became a subgroup (RM-23).
func Manages(ctx context.Context, orgID int64) (bool, error) {
	if len(grouptree.Ancestors(orgID)) == 0 {
		return true, nil
	}
	return db.GetEngine(ctx).Where("top_org_id = ?", orgID).Exist(new(slithub_placeholder_model.Placeholder))
}

// checkOwner lets an owner of the organisation or a site administrator through, for an organisation that Manages.
func checkOwner(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if doer == nil {
		return errNotFound
	}
	owner, err := grouprole.IsOwner(ctx, doer, org.ID) // owners of a parent count (A-414 item 13)
	if err != nil {
		return err
	}
	if !owner {
		return util.ErrorWrap(util.ErrPermissionDenied, "Must be an organization owner")
	}
	ok, err := Manages(ctx, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}

// MembershipView is one recorded membership.
type MembershipView struct {
	Repository string
	Permission string
}

// RequestView is one reassignment request.
type RequestView struct {
	ID               int64
	State            string
	Reported         bool
	Target           string
	Created, Updated timeutil.TimeStamp
}

// Row is one placeholder with its latest request.
type Row struct {
	*slithub_placeholder_model.Placeholder
	Login        string
	Memberships  []MembershipView
	Reassignment *RequestView
}

func userName(ctx context.Context, id int64) (string, error) {
	u, err := user_model.GetUserByID(ctx, id)
	if user_model.IsErrUserNotExist(err) {
		return user_model.GhostUserName, nil
	} else if err != nil {
		return "", err
	}
	return u.Name, nil
}

func view(ctx context.Context, r *slithub_placeholder_model.Reassignment) (*RequestView, error) {
	name, err := userName(ctx, r.TargetID)
	if err != nil {
		return nil, err
	}
	return &RequestView{ID: r.ID, State: r.State, Reported: r.Reported, Target: name, Created: r.CreatedUnix, Updated: r.UpdatedUnix}, nil
}

// List returns one page of the placeholders of the organisation, oldest first.
func List(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*Row, int64, error) {
	if err := checkOwner(ctx, doer, org); err != nil {
		return nil, 0, err
	}
	sess := db.GetEngine(ctx).Where("top_org_id = ?", org.ID).Asc("id")
	db.SetSessionPagination(sess, &opts)
	var found []*slithub_placeholder_model.Placeholder
	total, err := sess.FindAndCount(&found)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]*Row, 0, len(found))
	for _, p := range found {
		row := &Row{Placeholder: p, Memberships: []MembershipView{}}
		if row.Login, err = userName(ctx, p.UserID); err != nil {
			return nil, 0, err
		}
		var members []*slithub_placeholder_model.Membership
		if err := db.GetEngine(ctx).Where("placeholder_id = ?", p.ID).Asc("id").Find(&members); err != nil {
			return nil, 0, err
		}
		for _, m := range members {
			repo, err := repo_model.GetRepositoryByID(ctx, m.RepoID)
			if repo_model.IsErrRepoNotExist(err) {
				continue // the record of a deleted repository
			} else if err != nil {
				return nil, 0, err
			}
			// the row outlives a transfer: name no repository the doer may not see (R6)
			perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
			if err != nil {
				return nil, 0, err
			}
			if !perm.HasAnyUnitAccessOrPublicAccess() {
				continue
			}
			row.Memberships = append(row.Memberships, MembershipView{Repository: repo.FullName(), Permission: perm_model.AccessMode(m.AccessMode).ToString()})
		}
		latest := &slithub_placeholder_model.Reassignment{}
		has, err := db.GetEngine(ctx).Where("placeholder_id = ?", p.ID).Desc("id").Get(latest)
		if err != nil {
			return nil, 0, err
		}
		if has {
			if row.Reassignment, err = view(ctx, latest); err != nil {
				return nil, 0, err
			}
		}
		rows = append(rows, row)
	}
	return rows, total, nil
}

// Get returns one placeholder of the organisation by ID (all digits) or login (RM-10, RM-15).
func Get(ctx context.Context, doer *user_model.User, org *organization.Organization, ref string) (*Row, error) {
	if err := checkOwner(ctx, doer, org); err != nil {
		return nil, err
	}
	row := &slithub_placeholder_model.Placeholder{}
	sess := db.GetEngine(ctx).Where("top_org_id = ?", org.ID)
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil {
		sess = sess.And("id = ?", id)
	} else {
		u, err := user_model.GetUserByName(ctx, ref)
		if user_model.IsErrUserNotExist(err) {
			return nil, errNotFound
		} else if err != nil {
			return nil, err
		}
		sess = sess.And("user_id = ?", u.ID)
	}
	has, err := sess.Get(row)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, errNotFound
	}
	name, err := userName(ctx, row.UserID)
	if err != nil {
		return nil, err
	}
	return &Row{Placeholder: row, Login: name}, nil
}

func refuseTarget(login, reason string) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, "target %s cannot take a placeholder: %s (rule placeholder_target)", login, reason)
}

// checkTarget resolves the target login; the order of the checks is fixed (A-414 item 6). Accounts the doer may not
// see answer as unknown ones.
func checkTarget(ctx context.Context, doer *user_model.User, topOrgID int64, login string) (*user_model.User, error) {
	target, err := user_model.GetUserByName(ctx, login)
	if user_model.IsErrUserNotExist(err) {
		return nil, refuseTarget(login, "no such user")
	} else if err != nil {
		return nil, err
	}
	own := false
	if slithub_placeholder_model.IsAccount(target) {
		if own, err = db.GetEngine(ctx).Where("user_id = ? AND top_org_id = ?", target.ID, topOrgID).Exist(new(slithub_placeholder_model.Placeholder)); err != nil {
			return nil, err
		}
	} else if target.IsTypeBot() {
		if own, err = isOrgServiceAccount(ctx, target.ID, topOrgID); err != nil {
			return nil, err
		}
	}
	if !own {
		visible := user_model.IsUserVisibleToViewer(ctx, target, doer)
		if target.IsOrganization() {
			visible = organization.HasOrgOrUserVisible(ctx, target, doer)
		}
		if !visible {
			return nil, refuseTarget(login, "no such user")
		}
	}
	reason, err := invalidTarget(ctx, target, topOrgID)
	if err != nil {
		return nil, err
	} else if reason != "" {
		return nil, refuseTarget(login, reason)
	}
	return target, nil
}

func activeTargetKey(p *slithub_placeholder_model.Placeholder, targetID int64) string {
	return fmt.Sprintf("%d/%s/%d", p.TopOrgID, p.SourceHost, targetID)
}

// conflict is the 409 answer of RM-12 and RM-16 for a new request, or nil.
func conflict(ctx context.Context, p *Row, target *user_model.User) error {
	has, err := db.GetEngine(ctx).Where("active_placeholder = ?", p.ID).Exist(new(slithub_placeholder_model.Reassignment))
	if err != nil {
		return err
	} else if has {
		return util.ErrorWrap(util.ErrAlreadyExist, "placeholder %s already has a pending or completed reassignment (rule placeholder_one_target)", p.Login)
	}
	has, err = db.GetEngine(ctx).Where("placeholder_id = ? AND target_id = ?", p.ID, target.ID).And("reported = ?", true).Exist(new(slithub_placeholder_model.Reassignment))
	if err != nil {
		return err
	} else if has {
		return util.ErrorWrap(util.ErrAlreadyExist, "%s reported a reassignment of placeholder %s as unwanted (rule placeholder_reported)", target.Name, p.Login)
	}
	other := &slithub_placeholder_model.Reassignment{}
	has, err = db.GetEngine(ctx).Where("active_target = ?", activeTargetKey(p.Placeholder, target.ID)).Get(other)
	if err != nil || !has {
		return err
	}
	taken := &slithub_placeholder_model.Placeholder{}
	if _, err := db.GetEngine(ctx).Where("id = ?", other.PlaceholderID).Get(taken); err != nil {
		return err
	}
	name, err := userName(ctx, taken.UserID)
	if err != nil {
		return err
	}
	return util.ErrorWrap(util.ErrAlreadyExist, "%s already takes placeholder %s of source %s (rule placeholder_one_per_source)", target.Name, name, p.SourceHost)
}

func record(ctx context.Context, doer *user_model.User, action audit_model.Action, r *slithub_placeholder_model.Reassignment, before string) error {
	ids := map[string]any{"request_id": r.ID, "placeholder_id": r.PlaceholderID, "target_id": r.TargetID}
	var was any
	if before != "" {
		was = map[string]any{"state": before}
	}
	ids["state"] = r.State
	return slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromUserID(ctx, r.TopOrgID), was, ids)
}

// Request asks the target to take the placeholder's activity; a service account of the organisation is completed at
// once (RM-13).
func Request(ctx context.Context, doer *user_model.User, org *organization.Organization, ref, targetLogin string) (*RequestView, error) {
	p, err := Get(ctx, doer, org, ref)
	if err != nil {
		return nil, err
	}
	target, err := checkTarget(ctx, doer, p.TopOrgID, targetLogin)
	if err != nil {
		return nil, err
	}
	if err := conflict(ctx, p, target); err != nil {
		return nil, err
	}
	now, key := timeutil.TimeStampNow(), activeTargetKey(p.Placeholder, target.ID)
	r := &slithub_placeholder_model.Reassignment{
		PlaceholderID: p.ID, TopOrgID: p.TopOrgID, SourceHost: p.SourceHost, TargetID: target.ID, RequestedBy: doer.ID,
		State: slithub_placeholder_model.StatePending, CreatedUnix: now, UpdatedUnix: now, ActivePlaceholder: &p.ID, ActiveTarget: &key,
	}
	if target.IsTypeBot() {
		r.State = slithub_placeholder_model.StateCompleted
	}
	var issueIDs []int64
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, r); err != nil {
			return err
		}
		if err := record(ctx, doer, ActionRequest, r, ""); err != nil {
			return err
		}
		if r.State != slithub_placeholder_model.StateCompleted {
			return nil
		}
		if issueIDs, err = moveActivity(ctx, p.UserID, target.ID); err != nil {
			return err
		}
		return completed(ctx, r) // slithub: BR-MIG-04-015
	})
	if err != nil {
		if again := conflict(ctx, p, target); again != nil { // another request won the race
			return nil, again
		}
		return nil, err
	}
	reindex(ctx, issueIDs)
	if r.State == slithub_placeholder_model.StatePending {
		if err := notify(ctx, org, target, p, r); err != nil {
			log.Error("placeholder reassignment mail %d: %v", r.ID, err)
		}
	}
	return view(ctx, r)
}

func notify(ctx context.Context, org *organization.Organization, target *user_model.User, p *Row, r *slithub_placeholder_model.Reassignment) error {
	return slithub_mail.SendUser(ctx, target, tplMail, "slithub.mail.placeholder_reassignment", map[string]any{
		"SubjectArg": org.Name, "Organization": org.Name, "Placeholder": p.Login, "Username": p.SourceUsername, "Host": p.SourceHost,
		"Link": setting.AppURL + "user/settings/reassignments?request=" + strconv.FormatInt(r.ID, 10),
	})
}

// transition is one conditional update from the expected state; it is the first write of its transaction.
func transition(ctx context.Context, r *slithub_placeholder_model.Reassignment, expected, next string, reported bool) error {
	r.State, r.Reported, r.UpdatedUnix = next, reported, timeutil.TimeStampNow()
	cols := []string{"state", "reported", "updated_unix"}
	if next != slithub_placeholder_model.StateCompleted { // pending or completed keeps the guards
		r.ActivePlaceholder, r.ActiveTarget = nil, nil
		cols = append(cols, "active_placeholder", "active_target")
	}
	n, err := db.GetEngine(ctx).Where("id = ? AND state = ?", r.ID, expected).Cols(cols...).Update(r)
	if err != nil {
		return err
	}
	if n == 0 {
		return stateError(expected)
	}
	return nil
}

func stateError(expected string) error {
	return util.ErrorWrap(util.ErrAlreadyExist, "the reassignment is not %s (rule placeholder_state)", expected)
}

// Cancel ends the pending request of a placeholder (RM-14).
func Cancel(ctx context.Context, doer *user_model.User, org *organization.Organization, ref string) error {
	p, err := Get(ctx, doer, org, ref)
	if err != nil {
		return err
	}
	r := &slithub_placeholder_model.Reassignment{}
	has, err := db.GetEngine(ctx).Where("placeholder_id = ? AND state = ?", p.ID, slithub_placeholder_model.StatePending).Get(r)
	if err != nil {
		return err
	} else if !has {
		return stateError(slithub_placeholder_model.StatePending)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := transition(ctx, r, slithub_placeholder_model.StatePending, slithub_placeholder_model.StateCancelled, false); err != nil {
			return err
		}
		return record(ctx, doer, ActionCancel, r, slithub_placeholder_model.StatePending)
	})
}

// mine loads a request of which doer is the target; any other request answers not found (D5).
func mine(ctx context.Context, doer *user_model.User, requestID int64) (*slithub_placeholder_model.Reassignment, error) {
	r := &slithub_placeholder_model.Reassignment{}
	if doer == nil {
		return nil, errNotFound
	}
	has, err := db.GetEngine(ctx).Where("id = ? AND target_id = ?", requestID, doer.ID).Get(r)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, errNotFound
	}
	return r, nil
}

func answer(ctx context.Context, doer *user_model.User, requestID int64, action audit_model.Action, expected, next string, reported bool) error {
	r, err := mine(ctx, doer, requestID)
	if err != nil {
		return err
	}
	var issueIDs []int64
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := transition(ctx, r, expected, next, reported); err != nil {
			return err
		}
		if next == slithub_placeholder_model.StateCompleted {
			p := &slithub_placeholder_model.Placeholder{}
			has, err := db.GetEngine(ctx).Where("id = ?", r.PlaceholderID).Get(p)
			if err != nil {
				return err
			} else if !has {
				return errNotFound
			}
			if issueIDs, err = moveActivity(ctx, p.UserID, doer.ID); err != nil {
				return err
			}
		}
		if err := record(ctx, doer, action, r, expected); err != nil || next != slithub_placeholder_model.StateCompleted {
			return err
		}
		return completed(ctx, r) // slithub: BR-MIG-04-015
	}); err != nil {
		return err
	}
	reindex(ctx, issueIDs)
	return nil
}

// Accept moves the placeholder's activity to the doer, the target of the request.
func Accept(ctx context.Context, doer *user_model.User, requestID int64) error {
	return answer(ctx, doer, requestID, ActionAccept, slithub_placeholder_model.StatePending, slithub_placeholder_model.StateCompleted, false)
}

// Reject declines a pending request.
func Reject(ctx context.Context, doer *user_model.User, requestID int64) error {
	return answer(ctx, doer, requestID, ActionReject, slithub_placeholder_model.StatePending, slithub_placeholder_model.StateRejected, false)
}

// Report declines a pending request as unwanted; the placeholder cannot be sent to this user again (RM-16).
func Report(ctx context.Context, doer *user_model.User, requestID int64) error {
	return answer(ctx, doer, requestID, ActionReport, slithub_placeholder_model.StatePending, slithub_placeholder_model.StateRejected, true)
}

// Revoke stops later imports from mapping to the doer; past activity stays (RM-18).
func Revoke(ctx context.Context, doer *user_model.User, requestID int64) error {
	return answer(ctx, doer, requestID, ActionRevoke, slithub_placeholder_model.StateCompleted, slithub_placeholder_model.StateRevoked, false)
}

// Mine is one request shown to its target.
type Mine struct {
	ID                                                     int64
	State, Organization, Placeholder, SourceUsername, Host string
}

// Requests returns one page of the doer's requests, newest first, and their total; requestID > 0 narrows to that one.
func Requests(ctx context.Context, doer *user_model.User, requestID int64, opts db.ListOptions) ([]*Mine, int64, error) {
	sess := db.GetEngine(ctx).Where("target_id = ?", doer.ID).Desc("id")
	if requestID > 0 {
		sess = sess.And("id = ?", requestID)
	}
	db.SetSessionPagination(sess, &opts)
	var found []*slithub_placeholder_model.Reassignment
	total, err := sess.FindAndCount(&found)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*Mine, 0, len(found))
	for _, r := range found {
		p := &slithub_placeholder_model.Placeholder{}
		if _, err := db.GetEngine(ctx).Where("id = ?", r.PlaceholderID).Get(p); err != nil {
			return nil, 0, err
		}
		org, err := userName(ctx, r.TopOrgID)
		if err != nil {
			return nil, 0, err
		}
		name, err := userName(ctx, p.UserID)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, &Mine{ID: r.ID, State: r.State, Organization: org, Placeholder: name, SourceUsername: p.SourceUsername, Host: p.SourceHost})
	}
	return out, total, nil
}
