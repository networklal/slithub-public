// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package invite invites people by user name or e-mail with a role and expiry, and shares projects and groups with
// other groups (contract S31, BR-ORG-02-005, BR-ORG-02-027).
package invite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share "gitea.dev/models/slithub/share"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	slithub_role "gitea.dev/services/slithub/role"

	"xorm.io/builder"
)

// Audit actions (contract S31 section 4).
var (
	ActionInvitationCreate  = audit_model.Define("invitation_create", "Invited {target} to {scope}.")
	ActionInvitationAccept  = audit_model.Define("invitation_accept", "Accepted an invitation to {scope}.")
	ActionInvitationDelete  = audit_model.Define("invitation_delete", "Deleted an invitation to {scope}.")
	ActionAccessExpire      = audit_model.Define("access_expire", "Access of a member of {scope} expired.")
	ActionShareCreate       = audit_model.Define("share_create", "Shared {target} with a group.")
	ActionShareDelete       = audit_model.Define("share_delete", "Removed a share of {target}.")
	ActionSharePolicyUpdate = audit_model.Define("share_policy_update", "Changed the sharing policy of {scope}.")
)

const (
	tokenLen = 43 // 32 random bytes in URL-safe base64; not a tunable
	daySecs  = 24 * 3600

	tplInvitation  templates.TplName = "mail/slithub/invitation"
	tplAccessNotes templates.TplName = "mail/slithub/access_expiry"
)

// Error is a refusal "<field>: rule <rule>: <text>" with its HTTP status.
type Error struct {
	Status int
	Msg    string
	// Project is the project of a share_visibility refusal, whoever the doer is: a caller shows it or links to it
	// only after its own permission check (Msg is already masked).
	Project *repo_model.Repository
}

func (e *Error) Error() string { return e.Msg }

// Unwrap maps the status to the util kind, so generic handlers answer the same code.
func (e *Error) Unwrap() error {
	switch e.Status {
	case http.StatusNotFound:
		return util.ErrNotExist
	case http.StatusForbidden:
		return util.ErrPermissionDenied
	case http.StatusConflict:
		return util.ErrAlreadyExist
	case http.StatusUnprocessableEntity:
		return util.ErrUnprocessableContent
	}
	return util.ErrInvalidArgument
}

func refuse(status int, field, rule, format string, args ...any) error {
	return &Error{Status: status, Msg: field + ": rule " + rule + ": " + fmt.Sprintf(format, args...)}
}

// AsError returns the refusal inside err.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

func checkAuditor(ctx context.Context, doer *user_model.User) error {
	if doer == nil || doer.ID <= 0 {
		return refuse(http.StatusForbidden, "user", "signin", "sign in first")
	}
	if slithub_role_model.IsAuditor(ctx, doer) {
		return refuse(http.StatusForbidden, "user", "auditor", "auditor accounts make no changes")
	}
	return nil
}

// ParseExpiry reads YYYY-MM-DD or RFC 3339 and keeps the UTC date; "" is no expiry; a date not after today is 422.
func ParseExpiry(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, s); err != nil {
			return time.Time{}, refuse(http.StatusUnprocessableEntity, "expires_at", "expires_at", "a date as YYYY-MM-DD or RFC 3339")
		}
	}
	t = t.UTC()
	t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	today := time.Now().UTC().Truncate(daySecs * time.Second)
	if !t.After(today) {
		return time.Time{}, refuse(http.StatusUnprocessableEntity, "expires_at", "expires_at", "the expiry date must be after today")
	}
	return t, nil
}

func unixOf(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOf(u int64) *time.Time {
	if u <= 0 {
		return nil
	}
	t := time.Unix(u, 0).UTC()
	return &t
}

// DateOf formats an expiry as YYYY-MM-DD.
func DateOf(u int64) string {
	return time.Unix(u, 0).UTC().Format(time.DateOnly)
}

// Target is a team (organisation and group invitations) or a repository (project invitations).
type Target struct {
	Org  *organization.Organization
	Team *organization.Team
	Repo *repo_model.Repository
	// SignUp: the request may create accounts, so an e-mail invitation opens the sign-up (BR-IAM-02-001).
	SignUp bool
}

func isRepoAdmin(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (bool, error) {
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return false, err
	}
	return p.IsAdmin(), nil
}

func mayInvite(ctx context.Context, doer *user_model.User, t Target) error {
	if t.Repo != nil {
		ok, err := isRepoAdmin(ctx, doer, t.Repo)
		if err != nil || ok {
			return err
		}
		return refuse(http.StatusForbidden, "repository", "admin", "only repository administrators invite")
	}
	owner, err := grouprole.IsOwner(ctx, doer, t.Org.ID)
	if err != nil || owner {
		return err
	}
	if !t.Team.IsOwnerTeam() {
		m, err := slithub_team_model.IsMaintainer(ctx, t.Team.ID, doer.ID)
		if err != nil || m {
			return err
		}
	}
	return refuse(http.StatusForbidden, "team", "owner", "only owners or maintainers of the team invite")
}

// parseRole checks the role of a project invitation: a predefined key or the ID of a custom role visible at repo.
func parseRole(ctx context.Context, repo *repo_model.Repository, role string) (string, int64, error) {
	role = strings.TrimSpace(role)
	if key, ok := slithub_role_model.ParseRoleKey(role); ok {
		return key, 0, nil
	}
	if id, err := strconv.ParseInt(strings.TrimPrefix(role, "role:"), 10, 64); err == nil && id > 0 {
		r, err := slithub_role_model.GetRole(ctx, id)
		if err == nil && ((r.Scope == slithub_role_model.ScopeInstance) ||
			(r.Scope == slithub_role_model.ScopeOrg && r.OwnerID == repo.OwnerID) ||
			(r.Scope == slithub_role_model.ScopeRepo && r.OwnerID == repo.ID)) {
			return "", id, nil
		}
		if err != nil && !errors.Is(err, util.ErrNotExist) {
			return "", 0, err
		}
	}
	return "", 0, refuse(http.StatusUnprocessableEntity, "role", "role", "unknown role")
}

func orgIDOf(t Target) int64 {
	if t.Repo != nil {
		if t.Repo.Owner != nil && t.Repo.Owner.IsOrganization() {
			return t.Repo.OwnerID
		}
		return 0
	}
	return t.Org.ID
}

func scopeOf(t Target) audit_model.EntityRef {
	if t.Repo != nil {
		return audit.ScopeFromRepository(t.Repo)
	}
	return audit.ScopeFromUser(t.Org.AsUser())
}

func scopeName(t Target) string {
	if t.Repo != nil {
		return t.Repo.FullName()
	}
	return t.Org.Name + " / " + t.Team.Name
}

func fields(t Target, who string, role string, roleID, expires int64) map[string]any {
	m := map[string]any{"who": who, "expires_at": ""}
	if expires > 0 {
		m["expires_at"] = DateOf(expires)
	}
	if t.Repo != nil {
		m["repo_id"], m["role"], m["role_id"] = t.Repo.ID, role, roleID
	} else {
		m["team_id"], m["team"] = t.Team.ID, t.Team.Name
	}
	return m
}

// checkMaxPending runs inside the insert transaction: it locks the user row of the counted owner before counting, so
// parallel invitations of one owner count one after the other (X12-39, A-102).
func checkMaxPending(ctx context.Context, t Target) error {
	orgID := orgIDOf(t)
	var cond builder.Cond
	scope := registry.Scope{Kind: registry.ScopeInstance}
	ownerID := orgID
	if orgID > 0 {
		cond = builder.Eq{"org_id": orgID}
		scope = slithub_team_model.OrgScope(orgID)
	} else {
		ownerID = t.Repo.OwnerID
		cond = builder.Eq{"kind": slithub_share.KindRepo, "org_id": 0}.And(builder.In("repo_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": t.Repo.OwnerID})))
	}
	sess := db.GetEngine(ctx).Table("user").Cols("id").Where("id = ?", ownerID)
	if !setting.Database.Type.IsSQLite3() { // SQLite has one writer per database and no FOR UPDATE
		sess = sess.ForUpdate()
	}
	if _, err := sess.Get(new(int64)); err != nil {
		return err
	}
	n, err := slithub_share.CountInvitations(ctx, cond)
	if err != nil {
		return err
	}
	if limit := registry.Int(registry.KeyInviteMaxPending, scope); n >= limit {
		return &Error{Status: http.StatusTooManyRequests, Msg: fmt.Sprintf("email: rule %s: at most %d pending invitations", registry.KeyInviteMaxPending, limit)}
	}
	return nil
}

// Invite invites who (a user name or an e-mail address) to a team or a repository (BR-ORG-02-005 #3, 4.1).
func Invite(ctx context.Context, doer *user_model.User, t Target, who, role string, expires time.Time) (*api.SlithubInvitation, error) {
	if err := checkAuditor(ctx, doer); err != nil {
		return nil, err
	}
	if t.Repo != nil {
		if err := t.Repo.LoadOwner(ctx); err != nil {
			return nil, err
		}
	}
	if err := mayInvite(ctx, doer, t); err != nil {
		return nil, err
	}
	var key string
	var roleID int64
	if t.Repo != nil {
		var err error
		if key, roleID, err = parseRole(ctx, t.Repo, role); err != nil {
			return nil, err
		}
	} else if strings.TrimSpace(role) != "" {
		return nil, refuse(http.StatusUnprocessableEntity, "role", "team_role", "a team invitation gives the role of the team")
	}
	who = strings.TrimSpace(who)
	if who == "" {
		return nil, refuse(http.StatusUnprocessableEntity, "who", "who", "give a user name or an e-mail address")
	}
	exp := unixOf(expires)
	if !strings.Contains(who, "@") {
		return inviteUser(ctx, doer, t, who, key, roleID, exp)
	}
	return inviteEmail(ctx, doer, t, who, key, roleID, exp)
}

func result(t Target, key string, roleID, exp int64) *api.SlithubInvitation {
	res := &api.SlithubInvitation{Kind: slithub_share.KindTeam, Role: key, RoleID: roleID, ExpiresAt: timeOf(exp), CreatedAt: time.Now().UTC()}
	if t.Repo != nil {
		res.Kind, res.Repository = slithub_share.KindRepo, t.Repo.FullName()
	} else {
		res.Team = t.Team.Name
	}
	return res
}

func inviteUser(ctx context.Context, doer *user_model.User, t Target, name, key string, roleID, exp int64) (*api.SlithubInvitation, error) {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return nil, refuse(http.StatusUnprocessableEntity, "username", "user", "%s does not exist", name)
		}
		return nil, err
	}
	if u.IsOrganization() || !u.IsActive || u.ProhibitLogin {
		return nil, refuse(http.StatusUnprocessableEntity, "username", "user", "%s is not an active account", u.Name)
	}
	if t.Team != nil && t.Team.IsMember(ctx, u.ID) {
		return nil, refuse(http.StatusConflict, "username", "member", "%s is already a member of the team", u.Name)
	}
	if t.Team != nil {
		// As collab.CheckTeamMemberChange: only an owner brings an account into the organisation (BR-ORG-02-005).
		owner, err := grouprole.IsOwner(ctx, doer, t.Team.OrgID)
		if err != nil {
			return nil, err
		}
		if !owner {
			member, err := organization.IsOrganizationMember(ctx, t.Team.OrgID, u.ID)
			if err != nil {
				return nil, err
			}
			if !member {
				return nil, refuse(http.StatusUnprocessableEntity, "team", "member", "team maintainers add organisation members only; ask an owner to add %s", u.Name)
			}
		}
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		kind, target := slithub_share.KindTeam, int64(0)
		if t.Repo != nil {
			kind, target = slithub_share.KindRepo, t.Repo.ID
			if err := slithub_role.SetCollaboratorRole(ctx, doer, t.Repo, u, key, roleID); err != nil {
				return err
			}
		} else {
			target = t.Team.ID
			if err := org_service.AddTeamMember(ctx, t.Team, u); err != nil {
				return err
			}
		}
		if err := slithub_share.SetExpiry(ctx, kind, target, u.ID, exp, doer.ID); err != nil {
			return err
		}
		after := fields(t, u.Name, key, roleID, exp)
		after["username"], after["user_id"] = u.Name, u.ID
		return slithub_audit.RecordTx(ctx, doer, ActionInvitationCreate, scopeOf(t), nil, after)
	}); err != nil {
		return nil, err
	}
	res := result(t, key, roleID, exp)
	res.Username = u.Name
	return res, nil
}

func inviteEmail(ctx context.Context, doer *user_model.User, t Target, email, key string, roleID, exp int64) (*api.SlithubInvitation, error) {
	if err := user_model.ValidateEmail(email); err != nil {
		return nil, refuse(http.StatusUnprocessableEntity, "email", "email", "%s is not a valid e-mail address", email)
	}
	if setting.MailService == nil {
		return nil, refuse(http.StatusUnprocessableEntity, "email", "mail", "mail is not configured on this instance")
	}
	inv := &slithub_share.Invitation{Email: email, Role: key, RoleID: roleID, AccessExpiresUnix: exp, InviterID: doer.ID, OrgID: orgIDOf(t), CreatedUnix: time.Now().Unix()}
	if t.SignUp {
		inv.Signup = slithub_share.SignupOpen
	}
	var token string
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := checkMaxPending(ctx, t); err != nil {
			return err
		}
		if t.Repo != nil {
			n, err := slithub_share.CountInvitations(ctx, builder.Eq{"kind": slithub_share.KindRepo, "repo_id": t.Repo.ID, "email": email})
			if err != nil {
				return err
			}
			if n > 0 {
				return refuse(http.StatusConflict, "email", "duplicate", "already invited")
			}
			token = util.CryptoRandomString(tokenLen)
			h := slithub_share.HashToken(token)
			inv.Kind, inv.RepoID, inv.TokenHash = slithub_share.KindRepo, t.Repo.ID, &h
		} else {
			ti, err := organization.CreateTeamInvite(ctx, doer, t.Team, email)
			if err != nil {
				if organization.IsErrTeamInviteAlreadyExist(err) {
					return refuse(http.StatusConflict, "email", "duplicate", "already invited")
				}
				if organization.IsErrUserEmailAlreadyAdded(err) {
					return refuse(http.StatusConflict, "email", "member", "%s is already a member of the team", email)
				}
				return err
			}
			token = ti.Token
			inv.Kind, inv.TeamInviteID, inv.TeamID = slithub_share.KindTeam, ti.ID, t.Team.ID
		}
		if err := db.Insert(ctx, inv); err != nil {
			return err
		}
		after := fields(t, email, key, roleID, exp)
		after["email"], after["invitation_id"], after["signup"] = email, inv.ID, t.SignUp
		return slithub_audit.RecordTx(ctx, doer, ActionInvitationCreate, scopeOf(t), nil, after)
	}); err != nil {
		return nil, err
	}
	sendInvitation(ctx, inv, token, scopeName(t), doer.DisplayName(), false)
	res := result(t, key, roleID, exp)
	res.ID, res.Email, res.CreatedAt = inv.ID, email, time.Unix(inv.CreatedUnix, 0).UTC()
	return res, nil
}

// InviteLink is the accept link of an invitation token.
func InviteLink(kind, token string) string {
	if kind == slithub_share.KindRepo {
		return setting.AppURL + "repo/invite/" + token
	}
	return setting.AppURL + "org/invite/" + token
}

func sendInvitation(ctx context.Context, inv *slithub_share.Invitation, token, scope, inviter string, reminder bool) {
	subject := "slithub.invite.mail_subject"
	if reminder {
		subject = "slithub.invite.reminder_subject"
	}
	data := map[string]any{
		"Link": InviteLink(inv.Kind, token), "Scope": scope, "Inviter": inviter, "Reminder": reminder, "SubjectArg": scope,
		"Expiry": "",
	}
	if inv.AccessExpiresUnix > 0 {
		data["Expiry"] = DateOf(inv.AccessExpiresUnix)
	}
	if err := slithub_mail.SendAddress(ctx, inv.Email, "", tplInvitation, subject, data); err != nil {
		log.Error("slithub invitation mail of invitation %d: %v", inv.ID, err)
	}
}

// AcceptTeam accepts an upstream team invitation with its side row: membership and expiry in one transaction.
func AcceptTeam(ctx context.Context, doer *user_model.User, ti *organization.TeamInvite, team *organization.Team) error {
	if err := checkAuditor(ctx, doer); err != nil {
		return err
	}
	side, err := slithub_share.GetByTeamInvite(ctx, ti.ID)
	if err != nil {
		return err
	}
	org, err := organization.GetOrgByID(ctx, team.OrgID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if !team.IsMember(ctx, doer.ID) {
			if err := org_service.AddTeamMember(ctx, team, doer); err != nil {
				return err
			}
		}
		var exp int64
		before := map[string]any{"email": ti.Email, "team_id": team.ID, "team": team.Name, "expires_at": ""}
		if side != nil {
			exp = side.AccessExpiresUnix
			if exp > 0 {
				before["expires_at"] = DateOf(exp)
			}
			if err := slithub_share.SetExpiry(ctx, slithub_share.KindTeam, team.ID, doer.ID, exp, side.InviterID); err != nil {
				return err
			}
			if err := slithub_share.DeleteInvitation(ctx, side.ID); err != nil {
				return err
			}
		}
		if err := organization.RemoveInviteByID(ctx, ti.ID, team.ID); err != nil {
			return err
		}
		after := map[string]any{"user_id": doer.ID, "team_id": team.ID, "team": team.Name, "expires_at": before["expires_at"]}
		return slithub_audit.RecordTx(ctx, doer, ActionInvitationAccept, audit.ScopeFromUser(org.AsUser()), before, after)
	})
}

// RepoInvitation is the pending project invitation of a token, 404 when none.
func RepoInvitation(ctx context.Context, token string) (*slithub_share.Invitation, *repo_model.Repository, error) {
	inv, err := slithub_share.GetByToken(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	if inv == nil {
		return nil, nil, refuse(http.StatusNotFound, "token", "exists", "invitation not found")
	}
	repo, err := repo_model.GetRepositoryByID(ctx, inv.RepoID)
	if err != nil {
		if repo_model.IsErrRepoNotExist(err) {
			return nil, nil, refuse(http.StatusNotFound, "token", "exists", "invitation not found")
		}
		return nil, nil, err
	}
	return inv, repo, nil
}

// AcceptRepo accepts a project invitation: the S29 role and the expiry in one transaction.
func AcceptRepo(ctx context.Context, doer *user_model.User, token string) (*repo_model.Repository, error) {
	if err := checkAuditor(ctx, doer); err != nil {
		return nil, err
	}
	inv, repo, err := RepoInvitation(ctx, token)
	if err != nil {
		return nil, err
	}
	if inv.RoleID > 0 {
		if _, err := slithub_role_model.GetRole(ctx, inv.RoleID); err != nil {
			if errors.Is(err, util.ErrNotExist) {
				return nil, refuse(http.StatusConflict, "role", "role_deleted", "the invited role no longer exists; ask for a new invitation")
			}
			return nil, err
		}
	}
	inviter, err := user_model.GetUserByID(ctx, inv.InviterID)
	if err != nil && !user_model.IsErrUserNotExist(err) {
		return nil, err
	}
	if inviter == nil {
		return nil, refuse(http.StatusConflict, "token", "inviter", "the inviter may no longer invite")
	}
	if ok, err := isRepoAdmin(ctx, inviter, repo); err != nil {
		return nil, err
	} else if !ok {
		return nil, refuse(http.StatusConflict, "token", "inviter", "the inviter may no longer invite")
	}
	t := Target{Repo: repo}
	return repo, db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_role.SetCollaboratorRole(ctx, inviter, repo, doer, inv.Role, inv.RoleID); err != nil {
			return err
		}
		if err := slithub_share.SetExpiry(ctx, slithub_share.KindRepo, repo.ID, doer.ID, inv.AccessExpiresUnix, inv.InviterID); err != nil {
			return err
		}
		if err := slithub_share.DeleteInvitation(ctx, inv.ID); err != nil {
			return err
		}
		before := fields(t, inv.Email, inv.Role, inv.RoleID, inv.AccessExpiresUnix)
		after := fields(t, doer.Name, inv.Role, inv.RoleID, inv.AccessExpiresUnix)
		after["user_id"] = doer.ID
		return slithub_audit.RecordTx(ctx, doer, ActionInvitationAccept, audit.ScopeFromRepository(repo), before, after)
	})
}

// ToAPI converts an invitation row.
func ToAPI(ctx context.Context, inv *slithub_share.Invitation) *api.SlithubInvitation {
	res := &api.SlithubInvitation{
		ID: inv.ID, Kind: inv.Kind, Email: inv.Email, Role: inv.Role, RoleID: inv.RoleID,
		ExpiresAt: timeOf(inv.AccessExpiresUnix), CreatedAt: time.Unix(inv.CreatedUnix, 0).UTC(), RemindersSent: inv.RemindersSent,
	}
	if inv.TeamID > 0 {
		if team, err := organization.GetTeamByID(ctx, inv.TeamID); err == nil {
			res.Team = team.Name
		}
	}
	if inv.RepoID > 0 {
		if repo, err := repo_model.GetRepositoryByID(ctx, inv.RepoID); err == nil {
			res.Repository = repo.FullName()
		}
	}
	return res
}

// ListInvitations lists the pending e-mail invitations of a team target's organisation (all teams) or a repository.
func ListInvitations(ctx context.Context, doer *user_model.User, t Target, opts db.ListOptions) ([]*api.SlithubInvitation, int64, error) {
	var cond builder.Cond
	if t.Repo != nil {
		if ok, err := isRepoAdmin(ctx, doer, t.Repo); err != nil {
			return nil, 0, err
		} else if !ok {
			return nil, 0, refuse(http.StatusForbidden, "repository", "admin", "only repository administrators list invitations")
		}
		cond = builder.Eq{"kind": slithub_share.KindRepo, "repo_id": t.Repo.ID}
	} else {
		if ok, err := grouprole.IsOwner(ctx, doer, t.Org.ID); err != nil {
			return nil, 0, err
		} else if !ok {
			return nil, 0, refuse(http.StatusForbidden, "organization", "owner", "only owners list invitations")
		}
		cond = builder.Eq{"kind": slithub_share.KindTeam}.And(builder.In("team_id", builder.Select("id").From("team").Where(builder.Eq{"org_id": t.Org.ID})))
	}
	rows, total, err := slithub_share.ListInvitations(ctx, cond, opts)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*api.SlithubInvitation, 0, len(rows))
	for _, r := range rows {
		res = append(res, ToAPI(ctx, r))
	}
	return res, total, nil
}

// DeleteInvitation removes a pending invitation of the target (both rows of a team invitation).
func DeleteInvitation(ctx context.Context, doer *user_model.User, t Target, id int64) error {
	if err := checkAuditor(ctx, doer); err != nil {
		return err
	}
	inv, err := slithub_share.GetInvitationByID(ctx, id)
	if err != nil {
		return err
	}
	if inv == nil || (t.Repo != nil && inv.RepoID != t.Repo.ID) || (t.Repo == nil && inv.OrgID != t.Org.ID && (t.Team == nil || inv.TeamID != t.Team.ID)) ||
		(t.Repo == nil && inv.Kind != slithub_share.KindTeam) || (t.Repo != nil && inv.Kind != slithub_share.KindRepo) {
		return refuse(http.StatusNotFound, "invitation", "exists", "invitation not found")
	}
	if t.Repo == nil && t.Team == nil {
		team, err := organization.GetTeamByID(ctx, inv.TeamID)
		if err != nil {
			return err
		}
		t.Team = team
	}
	if err := mayInvite(ctx, doer, t); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return deleteInvitationTx(ctx, doer, inv, scopeOf(t), "removed")
	})
}

func deleteInvitationTx(ctx context.Context, doer *user_model.User, inv *slithub_share.Invitation, scope audit_model.EntityRef, reason string) error {
	if inv.TeamInviteID > 0 {
		if _, err := db.GetEngine(ctx).ID(inv.TeamInviteID).Delete(new(organization.TeamInvite)); err != nil {
			return err
		}
	}
	if err := slithub_share.DeleteInvitation(ctx, inv.ID); err != nil {
		return err
	}
	before := map[string]any{"invitation_id": inv.ID, "email": inv.Email, "team_id": inv.TeamID, "repo_id": inv.RepoID, "role": inv.Role, "role_id": inv.RoleID}
	return slithub_audit.RecordTx(ctx, doer, ActionInvitationDelete, scope, before, map[string]any{"reason": reason})
}

// RemoveTeamInvite deletes an upstream team invitation and its side row (team page "Remove"); false when the
// invitation has no side row, so upstream removes it.
func RemoveTeamInvite(ctx context.Context, doer *user_model.User, org *organization.Organization, team *organization.Team, teamInviteID int64) (bool, error) {
	side, err := slithub_share.GetByTeamInvite(ctx, teamInviteID)
	if err != nil || side == nil || side.TeamID != team.ID {
		return false, err
	}
	return true, DeleteInvitation(ctx, doer, Target{Org: org, Team: team}, side.ID)
}

// TeamExpiries maps member IDs to expiry dates and team_invite IDs to invitation expiry dates.
func TeamExpiries(ctx context.Context, team *organization.Team) (members, invites map[int64]string, err error) {
	members, invites = map[int64]string{}, map[int64]string{}
	es, err := slithub_share.ListExpiries(ctx, slithub_share.KindTeam, team.ID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range es {
		members[e.UserID] = DateOf(e.ExpiresUnix)
	}
	rows, _, err := slithub_share.ListInvitations(ctx, builder.Eq{"kind": slithub_share.KindTeam, "team_id": team.ID}, db.ListOptionsAll)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rows {
		if r.AccessExpiresUnix > 0 {
			invites[r.TeamInviteID] = DateOf(r.AccessExpiresUnix)
		}
	}
	return members, invites, nil
}

// RepoExpiry is one row of the repository list "Access expiries".
type RepoExpiry struct {
	User    *user_model.User
	RoleKey string
	Role    string
	Date    string
}

// RepoExpiries lists the users with an expiry row on repo, with their role.
func RepoExpiries(ctx context.Context, repo *repo_model.Repository) ([]*RepoExpiry, error) {
	es, err := slithub_share.ListExpiries(ctx, slithub_share.KindRepo, repo.ID)
	if err != nil {
		return nil, err
	}
	res := make([]*RepoExpiry, 0, len(es))
	for _, e := range es {
		u, err := user_model.GetUserByID(ctx, e.UserID)
		if err != nil {
			continue
		}
		row := &RepoExpiry{User: u, Date: DateOf(e.ExpiresUnix)}
		if a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, u.ID); err == nil && a != nil {
			if a.RoleID > 0 {
				if r, err := slithub_role_model.GetRole(ctx, a.RoleID); err == nil {
					row.Role = r.Name
				}
			} else {
				row.RoleKey = a.RoleKey
			}
		}
		res = append(res, row)
	}
	return res, nil
}
