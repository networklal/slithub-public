// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"errors"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_serviceaccount_model "gitea.dev/models/slithub/serviceaccount"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	auth_module "gitea.dev/modules/auth"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	slithub_setting "gitea.dev/services/slithub/setting"

	"xorm.io/builder"
)

// ActionOrgMemberRemoveTwofactor is the removal of a member without a second factor (contract S40 4.1, BR-GOV-02-004).
var ActionOrgMemberRemoveTwofactor = audit_model.Define("org_member_remove_twofactor", "Removed {member} from {scope}: no second factor.")

var removalQueue *queue.WorkerPoolQueue[int64]

func init() {
	slithub_setting.OnChange(registry.KeyAuthOrgTwofactorNoncompliance, func(ctx context.Context, doer *user_model.User, _, _ any) error {
		if slithub_role_model.IsAuditor(ctx, doer) {
			return util.ErrPermissionDenied
		}
		return nil
	})
}

func ownScope(orgID int64) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: orgID, OrgID: orgID} // subgroups apply their own row only
}

// OrgTwoFactorNoncompliance is the organisation's own choice: block (default) or remove.
func OrgTwoFactorNoncompliance(orgID int64) string {
	return registry.String(registry.KeyAuthOrgTwofactorNoncompliance, ownScope(orgID))
}

// SetOrgTwoFactorNoncompliance stores block or remove for org (owners only; an org the doer cannot see is 404) and
// queues the sweep of org; setting_set is recorded by SetMany (R8).
func SetOrgTwoFactorNoncompliance(ctx context.Context, doer, org *user_model.User, mode string) error {
	if !organization.HasOrgOrUserVisible(ctx, org, doer) {
		return util.ErrNotExist
	}
	ok, err := grouprole.IsOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return util.ErrPermissionDenied
	}
	if err := slithub_setting.SetMany(ctx, doer, slithub_setting.ScopeOfOrg(org), map[string]any{registry.KeyAuthOrgTwofactorNoncompliance: mode}); err != nil {
		return err
	}
	QueueOrgRemoval(org.ID)
	return nil
}

// QueueOrgRemoval queues the sweep of orgID; without a started queue (tests, CLI) it does nothing.
func QueueOrgRemoval(orgID int64) {
	if removalQueue == nil {
		return
	}
	if err := removalQueue.Push(orgID); err != nil && !errors.Is(err, queue.ErrAlreadyInQueue) {
		log.Error("slithub two-factor removal of org %d: queue: %v", orgID, err)
	}
}

// RemoveNoncompliant removes every member of orgID whom the organisation two-factor requirement blocks, when the
// organisation's own row chose remove; each removal is audited in its transaction and mailed after it. A failure of
// one member is logged and the sweep goes on.
func RemoveNoncompliant(ctx context.Context, orgID int64) error {
	eff := registry.Resolve(registry.KeyAuthOrgTwofactorNoncompliance, ownScope(orgID))
	if eff.Value != registry.NoncomplianceRemove || eff.Current == nil {
		return nil
	}
	if required, _, _ := slithub_signin_model.OrgTwoFactorPolicy(orgID); !required {
		return nil
	}
	org, err := organization.GetOrgByID(ctx, orgID)
	if organization.IsErrOrgNotExist(err) || user_model.IsErrUserNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	actor, err := user_model.GetUserByID(ctx, eff.Current.UpdatedBy)
	if err != nil {
		actor = user_model.NewGhostUser()
	}
	members, err := RemovalCandidates(ctx, org)
	if err != nil {
		return err
	}
	for _, member := range members {
		err = db.WithTx(ctx, func(ctx context.Context) error {
			if err := org_service.RemoveOrgUser(ctx, org, member); err != nil {
				return err
			}
			return slithub_audit.RecordTxWith(ctx, actor, ActionOrgMemberRemoveTwofactor, audit.ScopeFromUser(org.AsUser()),
				map[string]any{"member_id": member.ID}, nil, map[string]any{"member": member.Name})
		})
		if err != nil {
			log.Error("slithub two-factor removal of user %d from org %d: %v", member.ID, orgID, err)
			continue
		}
		if err := slithub_mail.SendUser(ctx, member, "mail/slithub/org_twofactor_removed", "slithub.mail.org_twofactor_removed",
			map[string]any{"SubjectArg": org.Name, "Org": org.Name}); err != nil {
			log.Error("slithub two-factor removal mail to user %d: %v", member.ID, err)
		}
	}
	return nil
}

// RemovalCandidates lists the members of org whom a two-factor requirement in remove mode would remove: not a bot,
// not a service account, not a site administrator, not an owner of org or an ancestor group, without a second factor
// and not owned by SCIM or the directory. It does not read the requirement, so the web form can ask before it is
// stored (contract X16c 4.9). A lookup error of one member is logged and skips him.
// The exemptions are the twin of OrgTwoFactorAccess (models/slithub/signin/orgtwofactor.go); a change to one must change the other.
func RemovalCandidates(ctx context.Context, org *organization.Organization) ([]*user_model.User, error) {
	var ous []*organization.OrgUser
	// the enrolled are left out here, not one by one: the sweep runs every few seconds (X21b)
	enrolled := builder.Or(
		builder.Exists(builder.Select("id").From("two_factor").Where(builder.Expr("two_factor.uid = org_user.uid"))),
		builder.Exists(builder.Select("id").From("webauthn_credential").Where(builder.Expr("webauthn_credential.user_id = org_user.uid"))),
	)
	if err := db.GetEngine(ctx).Where(builder.Eq{"org_id": org.ID}.And(builder.Not{enrolled})).Find(&ous); err != nil {
		return nil, err
	}
	var out []*user_model.User
	for _, ou := range ous {
		member, err := user_model.GetUserByID(ctx, ou.UID)
		if err != nil {
			log.Error("slithub two-factor removal: user %d: %v", ou.UID, err)
			continue
		}
		if member.Type == user_model.UserTypeBot || member.IsAdmin { // a bot is not a person (contract X16 4.4, D-168)
			continue
		}
		if sa, err := slithub_serviceaccount_model.Get(ctx, member.ID); err != nil || sa != nil { // nor is a service account
			if err != nil {
				log.Error("slithub two-factor removal: service account lookup of user %d: %v", member.ID, err)
			}
			continue
		}
		if owner, err := grouprole.IsOwner(ctx, member, org.ID); err != nil || owner {
			if err != nil {
				log.Error("slithub two-factor removal: owner check of user %d in org %d: %v", member.ID, org.ID, err)
			}
			continue
		}
		if ownedByIdP(ctx, member, org) { // the next directory or SCIM run would add him back: blocked, not removed
			log.Info("slithub two-factor removal: user %d in org %d is owned by the directory or SCIM, blocked, not removed", member.ID, org.ID)
			continue
		}
		out = append(out, member)
	}
	return out, nil
}

// ownedByIdP reports whether the identity provider owns member's membership of org: a SCIM user mapping (a lookup
// error counts as owned) or an LDAP login source of the member whose group team map names org (contract X16 4.4).
func ownedByIdP(ctx context.Context, member *user_model.User, org *organization.Organization) bool {
	if scim, err := slithub_scim_model.IsSCIMUserErr(ctx, member.ID); err != nil || scim {
		if err != nil {
			log.Error("slithub two-factor removal: SCIM lookup of user %d: %v", member.ID, err)
		}
		return true
	}
	if member.LoginSource == 0 {
		return false
	}
	var cfg string
	has, err := db.GetEngine(ctx).Table("login_source").Where(builder.Eq{"id": member.LoginSource}.And(builder.In("type", auth_model.LDAP, auth_model.DLDAP))).Cols("cfg").Get(&cfg)
	if err != nil {
		log.Error("slithub two-factor removal: login source of user %d: %v", member.ID, err)
		return true
	}
	if !has || cfg == "" {
		return false
	}
	var c struct{ GroupTeamMap string }
	if err := json.UnmarshalHandleDoubleEncode([]byte(cfg), &c); err != nil {
		log.Error("slithub two-factor removal: login source %d cfg: %v", member.LoginSource, err)
		return true
	}
	m, err := auth_module.UnmarshalGroupTeamMapping(c.GroupTeamMap)
	if err != nil {
		return true
	}
	for _, orgs := range m {
		for name := range orgs {
			if strings.EqualFold(name, org.Name) {
				return true
			}
		}
	}
	return false
}

func handleOrgRemoval(ids ...int64) []int64 {
	ctx := graceful.GetManager().ShutdownContext()
	for _, id := range ids {
		if err := RemoveNoncompliant(ctx, id); err != nil {
			log.Error("slithub two-factor removal of org %d: %v", id, err)
		}
	}
	return nil
}

// InitOrgRemoval starts the removal queue and the sweep loop (hook 10). The loop queues every organisation with a
// remove row, then waits auth.org_twofactor_sweep_seconds, read on every pass (R9); it ends on shutdown.
func InitOrgRemoval() error {
	ctx := graceful.GetManager().ShutdownContext()
	removalQueue = queue.CreateUniqueQueue(ctx, "slithub_twofactor_removal", handleOrgRemoval)
	if removalQueue == nil {
		return errors.New("unable to create slithub_twofactor_removal queue")
	}
	go graceful.GetManager().RunWithCancel(removalQueue)
	go func() {
		for {
			for _, id := range registry.ScopeIDsWithValue(registry.KeyAuthOrgTwofactorNoncompliance, registry.ScopeOrg, registry.NoncomplianceRemove) {
				QueueOrgRemoval(id)
			}
			t := time.NewTimer(time.Duration(registry.Int(registry.KeyAuthOrgTwofactorSweepSeconds, registry.Scope{Kind: registry.ScopeInstance})) * time.Second)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
	return nil
}
