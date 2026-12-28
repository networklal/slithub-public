// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oauthapproval is the service of the OAuth application restriction of organisations: the switch, the queue,
// the decisions, member requests and the instance approval policy (contract S42 section 4, BR-IAM-05-015,
// BR-IAM-06-026). Every change is audited in its transaction (R8).
package oauthapproval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Audit actions (contract S42 section 4.9, R7).
var (
	ActionRestrictionUpdate    = audit_model.Define("oauth_restriction_update", "Changed the OAuth application restriction of {scope}.")
	ActionAppRequestCreate     = audit_model.Define("oauth_app_request_create", "Requested approval of OAuth application {app} in {scope}.")
	ActionAppApprove           = audit_model.Define("oauth_app_approve", "Approved OAuth application {app} in {scope}.")
	ActionAppDeny              = audit_model.Define("oauth_app_deny", "Denied OAuth application {app} in {scope}.")
	ActionAppRevoke            = audit_model.Define("oauth_app_revoke", "Revoked OAuth application {app} in {scope}.")
	ActionAppAutoApprove       = audit_model.Define("oauth_app_auto_approve", "Approved OAuth application {app} in {scope} by auto-approval.")
	ActionApprovalPolicyUpdate = audit_model.Define("oauth_approval_policy_update", "Changed the OAuth application approval policy.")
)

// Decisions of the queue.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
	DecisionRevoke  = "revoke"
)

// maxReasonLen mirrors the column width slithub_oauth_app_request.reason VARCHAR(255) (A-50: not a registry limit).
const maxReasonLen = 255

var errNotAuthorised = util.ErrorWrap(util.ErrNotExist, "oauth: rule oauth_app_request: you have not authorised this application")

// ErrNotMember is returned by OwnApplications for a viewer without a membership row (still a util.ErrNotExist).
var ErrNotMember = util.ErrorWrap(util.ErrNotExist, "oauth: not a member of this organisation")

func instance() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

func requireOwner(ctx context.Context, doer, org *user_model.User) error {
	if org == nil || !org.IsOrganization() {
		return util.ErrNotExist
	}
	ok, err := grouprole.IsOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return util.ErrNotExist
	}
	return nil
}

// RestrictionState is the restriction of org: its own value, and whether an ancestor restricts (by: its name).
func RestrictionState(ctx context.Context, org *user_model.User) (own, inherited bool, by string) {
	own = tokenscope.Restricts(org.ID)
	if id := tokenscope.RestrictingAncestor(org.ID); id != 0 {
		inherited = true
		if u, err := user_model.GetUserByID(ctx, id); err == nil {
			by = u.Name
		}
	}
	return own, inherited, by
}

// storedBool reads the value at exactly s for an audit before-value.
func storedBool(ctx context.Context, s registry.Scope, key string) (bool, error) {
	row, found, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
	if err != nil {
		return false, err
	}
	var value any
	if found {
		var ok bool
		value, ok = row.Decode()
		if !ok {
			return false, fmt.Errorf("oauth: invalid stored setting %s", key)
		}
	} else {
		entry, ok := registry.Lookup(key)
		if !ok {
			return false, fmt.Errorf("oauth: unknown setting %s", key)
		}
		value = entry.Default()
	}
	on, ok := value.(bool)
	if !ok {
		return false, fmt.Errorf("oauth: setting %s is not a boolean", key)
	}
	return on, nil
}

// SetRestriction turns the restriction of org on or off (contract S42 section 4.1); an ancestor's restriction cannot
// be turned off below it (Reading R4).
func SetRestriction(ctx context.Context, doer, org *user_model.User, on bool) error {
	if err := requireOwner(ctx, doer, org); err != nil {
		return err
	}
	_, inherited, by := RestrictionState(ctx, org)
	if !on && inherited {
		return util.ErrorWrap(util.ErrUnprocessableContent, "oauth: rule oauth_restriction_inherited: the restriction is set by %s and cannot be turned off here", by)
	}
	s := slithub_setting.ScopeOfOrg(org)
	err := db.WithTx(ctx, func(ctx context.Context) error {
		before, err := storedBool(ctx, s, registry.KeyOAuthAppsRestricted)
		if err != nil {
			return err
		}
		if _, err := slithub_setting.Set(ctx, doer, s, registry.KeyOAuthAppsRestricted, on); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRestrictionUpdate, audit.ScopeFromUser(org),
			map[string]any{"restricted": before}, map[string]any{"restricted": on})
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

// QueueEntry is one row of the queue with resolved names (Reading R6).
type QueueEntry struct {
	AppID    int64
	Name     string
	Owner    string
	Members  int64
	State    string
	Requests []*QueueRequest
}

// QueueRequest is a request filed by a member.
type QueueRequest struct {
	RequesterID int64
	Requester   string
	Reason      string
	Created     time.Time
}

func ownerName(ctx context.Context, uid int64) string {
	if uid == 0 {
		return "instance"
	}
	if u, err := user_model.GetUserByID(ctx, uid); err == nil {
		return u.Name
	}
	return ""
}

func entryOf(ctx context.Context, r *slithub_oauthapproval_model.QueueRow) *QueueEntry {
	e := &QueueEntry{AppID: r.AppID, Name: r.AppName, Owner: ownerName(ctx, r.AppUID), Members: r.Members, State: r.State, Requests: []*QueueRequest{}}
	for _, q := range r.Requests {
		name := ""
		if u, err := user_model.GetUserByID(ctx, q.RequesterID); err == nil {
			name = u.Name
		}
		e.Requests = append(e.Requests, &QueueRequest{RequesterID: q.RequesterID, Requester: name, Reason: q.Reason, Created: time.Unix(q.CreatedUnix, 0).UTC()})
	}
	return e
}

// Queue lists the applications of org for its owners (contract S42 section 4.4).
func Queue(ctx context.Context, doer, org *user_model.User) ([]*QueueEntry, error) {
	if err := requireOwner(ctx, doer, org); err != nil {
		return nil, err
	}
	rows, err := slithub_oauthapproval_model.Queue(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := make([]*QueueEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, entryOf(ctx, r))
	}
	return out, nil
}

// Entry is the queue row of appID in org; an application outside the queue is not exist (A-19: its name and owner
// are not shown to an owner whose members never used it).
func Entry(ctx context.Context, org *user_model.User, appID int64) (*QueueEntry, error) {
	rows, err := slithub_oauthapproval_model.Queue(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.AppID == appID {
			return entryOf(ctx, r), nil
		}
	}
	return nil, util.ErrNotExist
}

// inQueue reports whether app is in the queue of org (a member grant, a request or a decision row of org) or is
// owned by org; Decide answers not exist for any other application of the instance.
func inQueue(ctx context.Context, org *user_model.User, app *auth_model.OAuth2Application) (bool, error) {
	if app.UID == org.ID {
		return true, nil
	}
	rows, err := slithub_oauthapproval_model.Queue(ctx, org.ID)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if r.AppID == app.ID {
			return true, nil
		}
	}
	return false, nil
}

func stateOf(ctx context.Context, orgID, appID int64) (string, error) {
	a, err := slithub_oauthapproval_model.GetApproval(ctx, orgID, appID)
	if err != nil {
		return "", err
	}
	if a == nil {
		return slithub_oauthapproval_model.StatePending, nil
	}
	return a.State, nil
}

func application(ctx context.Context, appID int64) (*auth_model.OAuth2Application, error) {
	app, err := auth_model.GetOAuth2ApplicationByID(ctx, appID)
	if auth_model.IsErrOAuthApplicationNotFound(err) {
		return nil, util.ErrNotExist
	}
	return app, err
}

// Decide approves, denies or revokes appID for org (contract S42 section 4.5); the requests of the application are
// deleted in the same transaction (D1).
func Decide(ctx context.Context, doer, org *user_model.User, appID int64, decision string) error {
	if err := requireOwner(ctx, doer, org); err != nil {
		return err
	}
	var action audit_model.Action
	switch decision {
	case DecisionApprove:
		action = ActionAppApprove
	case DecisionDeny:
		action = ActionAppDeny
	case DecisionRevoke:
		action = ActionAppRevoke
	default:
		return util.ErrorWrap(util.ErrUnprocessableContent, "oauth: rule oauth_decision: decision must be approve, deny or revoke")
	}
	app, err := application(ctx, appID)
	if err != nil {
		return err
	}
	if ok, err := inQueue(ctx, org, app); err != nil {
		return err
	} else if !ok {
		return util.ErrNotExist
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := stateOf(ctx, org.ID, app.ID)
		if err != nil {
			return err
		}
		after := slithub_oauthapproval_model.StateApproved
		switch {
		case decision == DecisionDeny && before == slithub_oauthapproval_model.StateApproved:
			return util.ErrorWrap(util.ErrAlreadyExist, "oauth: rule oauth_decision: use revoke for an approved application")
		case decision == DecisionRevoke && before != slithub_oauthapproval_model.StateApproved:
			return util.ErrorWrap(util.ErrAlreadyExist, "oauth: rule oauth_decision: the application is not approved")
		case decision != DecisionApprove:
			after = slithub_oauthapproval_model.StateDenied
		}
		if err := slithub_oauthapproval_model.SetState(ctx, org.ID, app.ID, after, doer.ID); err != nil {
			return err
		}
		n, err := slithub_oauthapproval_model.DeleteRequests(ctx, org.ID, app.ID)
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromUser(org),
			map[string]any{"app_id": app.ID, "app": app.Name, "state": before},
			map[string]any{"app_id": app.ID, "app": app.Name, "state": after, "requests": n})
	})
}

// RequestApproval files the request of member doer for appID in org (contract S42 section 4.6); with
// oauth_apps.auto_approve on, the system approves it at once. It reports whether it was auto-approved.
func RequestApproval(ctx context.Context, doer, org *user_model.User, appID int64, reason string) (bool, error) {
	if doer == nil || org == nil || !org.IsOrganization() {
		return false, util.ErrNotExist
	}
	member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID)
	if err != nil {
		return false, err
	}
	if !member {
		return false, util.ErrNotExist
	}
	app, err := application(ctx, appID)
	if errors.Is(err, util.ErrNotExist) {
		return false, errNotAuthorised
	}
	if err != nil {
		return false, err
	}
	grant, err := app.GetGrantByUserID(ctx, doer.ID)
	if err != nil {
		return false, err
	}
	if grant == nil {
		return false, errNotAuthorised
	}
	if utf8.RuneCountInString(reason) > maxReasonLen {
		return false, util.ErrorWrap(util.ErrUnprocessableContent, "oauth: rule oauth_app_request: reason is longer than 255 characters")
	}
	auto := false
	err = db.WithTx(ctx, func(ctx context.Context) error {
		before, err := stateOf(ctx, org.ID, app.ID)
		if err != nil {
			return err
		}
		if before == slithub_oauthapproval_model.StateApproved {
			return util.ErrorWrap(util.ErrAlreadyExist, "oauth: rule oauth_app_request: the application is already approved")
		}
		if err := slithub_oauthapproval_model.UpsertRequest(ctx, org.ID, app.ID, doer.ID, reason); err != nil {
			return err
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionAppRequestCreate, audit.ScopeFromUser(org), nil,
			map[string]any{"app_id": app.ID, "app": app.Name, "reason": reason}); err != nil {
			return err
		}
		if !registry.Bool(registry.KeyOAuthAppsAutoApprove, instance()) {
			return nil
		}
		auto = true
		if err := slithub_oauthapproval_model.SetState(ctx, org.ID, app.ID, slithub_oauthapproval_model.StateApproved, 0); err != nil {
			return err
		}
		if _, err := slithub_oauthapproval_model.DeleteRequests(ctx, org.ID, app.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, user_model.NewGhostUser(), ActionAppAutoApprove, audit.ScopeFromUser(org),
			map[string]any{"state": before},
			map[string]any{"app_id": app.ID, "app": app.Name, "state": slithub_oauthapproval_model.StateApproved, "policy": registry.KeyOAuthAppsAutoApprove})
	})
	return auto, err
}

// RequestableApps lists the applications doer authorised that org has not approved (the request form).
func RequestableApps(ctx context.Context, doer, org *user_model.User) ([]*auth_model.OAuth2Application, error) {
	grants, err := auth_model.GetOAuth2GrantsByUserID(ctx, doer.ID)
	if err != nil {
		return nil, err
	}
	var out []*auth_model.OAuth2Application
	for _, g := range grants {
		if g.Application == nil {
			continue
		}
		st, err := stateOf(ctx, org.ID, g.ApplicationID)
		if err != nil {
			return nil, err
		}
		if st != slithub_oauthapproval_model.StateApproved {
			out = append(out, g.Application)
		}
	}
	return out, nil
}

// OwnApplication is one application the member authorised, with this organisation's decision on it (H-01, RX-5).
type OwnApplication struct {
	AppID   int64
	Name    string
	State   string
	Waiting bool
}

// OwnApplications lists the applications doer authorised, ordered by name, with this organisation's state and
// whether doer's own request is open. Read only; it shows nothing of any other member.
func OwnApplications(ctx context.Context, doer, org *user_model.User) ([]*OwnApplication, error) {
	if doer == nil || org == nil || !org.IsOrganization() {
		return nil, util.ErrNotExist
	}
	member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID)
	if err != nil {
		return nil, err
	}
	if !member {
		return nil, ErrNotMember
	}
	grants, err := auth_model.GetOAuth2GrantsByUserID(ctx, doer.ID)
	if err != nil {
		return nil, err
	}
	waiting, err := slithub_oauthapproval_model.OwnRequestAppIDs(ctx, org.ID, doer.ID)
	if err != nil {
		return nil, err
	}
	out := make([]*OwnApplication, 0, len(grants))
	for _, g := range grants {
		if g.Application == nil {
			continue
		}
		st, err := stateOf(ctx, org.ID, g.ApplicationID)
		if err != nil {
			return nil, err
		}
		out = append(out, &OwnApplication{AppID: g.ApplicationID, Name: g.Application.Name, State: st, Waiting: slices.Contains(waiting, g.ApplicationID)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// AutoApprove is the instance approval policy.
func AutoApprove() bool { return registry.Bool(registry.KeyOAuthAppsAutoApprove, instance()) }

// SetApprovalPolicy stores oauth_apps.auto_approve (contract S42 section 4.7); site administrators only.
func SetApprovalPolicy(ctx context.Context, doer *user_model.User, autoApprove bool) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrorWrap(util.ErrPermissionDenied, "oauth: rule admin_only: only a site administrator sets the approval policy")
	}
	s := slithub_setting.ScopeInstance()
	err := db.WithTx(ctx, func(ctx context.Context) error {
		before, err := storedBool(ctx, s, registry.KeyOAuthAppsAutoApprove)
		if err != nil {
			return err
		}
		if _, err := slithub_setting.Set(ctx, doer, s, registry.KeyOAuthAppsAutoApprove, autoApprove); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionApprovalPolicyUpdate, audit.ScopeSystem(),
			map[string]any{"auto_approve": before}, map[string]any{"auto_approve": autoApprove})
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

// IsNotExist reports a 404 of this service.
func IsNotExist(err error) bool { return errors.Is(err, util.ErrNotExist) }
