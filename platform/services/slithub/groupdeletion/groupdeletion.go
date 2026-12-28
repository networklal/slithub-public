// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package groupdeletion is the two-stage group deletion: soft delete, restore, purge and recreate (contract S11,
// BR-ORG-01-028 to -030). It sits apart from services/slithub/group because services/repository imports that package.
package groupdeletion

import (
	"context"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	actions_service "gitea.dev/services/actions"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_repopolicy "gitea.dev/services/slithub/repopolicy" // slithub: BR-ORG-03-005
	slithub_setting "gitea.dev/services/slithub/setting"
)

var (
	ActionGroupDelete   = audit_model.Define("group_delete", "Deleted group {scope}: read-only and pending deletion.")
	ActionGroupRestore  = audit_model.Define("group_restore", "Restored group {scope} from pending deletion.")
	ActionGroupPurge    = audit_model.Define("group_purge", "Permanently deleted group {scope}.")
	ActionGroupRecreate = audit_model.Define("group_recreate", "Recreated organization {scope} from the audit record.")
)

const secondsPerDay = 24 * 3600 // unit constant (A-50), not a limit

// rule names of the refusals (contract S11 4.5)
const (
	RuleOwner           = "owner"
	RuleNotPending      = "not_pending"
	RulePendingAncestor = "pending_ancestor"
	RuleConfirmPath     = "confirm_path"
)

func refuse(kind error, rule, msg string) error {
	return &slithub_group.RuleError{Kind: kind, Rule: rule, Msg: msg}
}

func rfc3339(ts timeutil.TimeStamp) string { return ts.AsTime().UTC().Format(time.RFC3339) }

// guard: visible to doer and doer is an owner of the group or of an ancestor (D8).
func guard(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if doer == nil || !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
		return util.ErrNotExist
	}
	ok, err := grouprole.IsOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return refuse(util.ErrPermissionDenied, RuleOwner, "group: rule owner: only an owner of "+slithub_group.FullPath(org)+" or of a parent group may do this")
	}
	return nil
}

// pendingAncestor is the nearest ancestor with its own pending row.
func pendingAncestor(ctx context.Context, orgID int64) (int64, bool, error) {
	for _, a := range grouptree.Ancestors(orgID) {
		_, has, err := slithub_group_model.GetDeletion(ctx, a)
		if err != nil || has {
			return a, has, err
		}
	}
	return 0, false, nil
}

func pathOfID(ctx context.Context, orgID int64) string {
	if p, ok := grouptree.PathOf(orgID); ok {
		return p
	}
	if u, err := user_model.GetUserByID(ctx, orgID); err == nil {
		return u.Name
	}
	return ""
}

// ownRow returns the group's own row or 409 rule not_pending.
func ownRow(ctx context.Context, org *organization.Organization) (*slithub_group_model.GroupDeletion, error) {
	d, has, err := slithub_group_model.GetDeletion(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, refuse(util.ErrAlreadyExist, RuleNotPending, "group: rule not_pending: "+slithub_group.FullPath(org)+" is not pending deletion")
	}
	return d, nil
}

// appsRefusal is err when set, else 409 rule apps naming the apps the group or its subgroups own (X13-32, D-116).
func appsRefusal(org *organization.Organization, names []string, err error) error {
	if err != nil {
		return err
	}
	return refuse(util.ErrAlreadyExist, "apps", "group: rule apps: "+slithub_group.FullPath(org)+" owns apps "+strings.Join(names, ", ")+"; delete them first")
}

// SoftDelete makes the group and its subtree read-only and pending deletion (BR-ORG-01-028 #1).
func SoftDelete(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if err := guard(ctx, doer, org); err != nil {
		return err
	}
	if grouptree.IsPendingDeletion(org.ID) {
		return refuse(util.ErrAlreadyExist, slithub_group.RulePendingDeletion, "group: rule pending_deletion: "+slithub_group.FullPath(org)+" is already pending deletion")
	}
	if err := slithub_repopolicy.CheckGroupDeletion(ctx, org); err != nil { // slithub: BR-ORG-03-005
		return err // slithub: BR-ORG-03-005
	} // slithub: BR-ORG-03-005
	ids, err := slithub_group_model.SubtreeIDs(ctx, org.ID)
	if err != nil {
		return err
	}
	if names, err := slithub_apps_model.OwnedAppNames(ctx, ids); err != nil || len(names) > 0 { // slithub: BR-ORG-01-001
		return appsRefusal(org, names, err) // slithub: BR-ORG-01-001
	} // slithub: BR-ORG-01-001
	days := registry.Int(registry.KeyGroupsDeletionRetentionDays, slithub_setting.ScopeOfOrg(org.AsUser()))
	now := timeutil.TimeStampNow()
	d := &slithub_group_model.GroupDeletion{OrgID: org.ID, DeletedBy: doer.ID, DeletedUnix: now, DueUnix: now + timeutil.TimeStamp(days*secondsPerDay)}
	var archived []int64
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		ids, err := slithub_group_model.SubtreeIDs(ctx, org.ID)
		if err != nil {
			return err
		}
		if archived, err = slithub_group_model.InsertDeletion(ctx, d, ids); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupDelete, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"state": "active"},
			map[string]any{"state": "pending_deletion", "due_at": rfc3339(d.DueUnix), "retention_days": days, "archived_repositories": len(archived)})
	}); err != nil {
		return err
	}
	slithub_group_model.Reload(ctx)
	if len(archived) > 0 {
		repos, err := repo_model.GetRepositoriesMapByIDs(ctx, archived)
		if err != nil {
			log.Error("slithub group deletion schedules: %v", err)
		}
		for _, r := range repos {
			if err := actions_service.CleanRepoScheduleTasks(ctx, r); err != nil {
				log.Error("slithub group deletion schedules: %v", err)
			}
		}
	}
	return nil
}

// Restore ends the pending deletion of a group (BR-ORG-01-030 #1).
func Restore(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if err := guard(ctx, doer, org); err != nil {
		return err
	}
	return restore(ctx, doer, org, "owner")
}

func restore(ctx context.Context, doer *user_model.User, org *organization.Organization, reason string) error {
	d, err := ownRow(ctx, org)
	if err != nil {
		return err
	}
	if anc, has, err := pendingAncestor(ctx, org.ID); err != nil {
		return err
	} else if has {
		return refuse(util.ErrAlreadyExist, RulePendingAncestor, "group: rule pending_ancestor: restore the parent group "+pathOfID(ctx, anc)+" first")
	}
	var unarchived []int64
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		ids, err := slithub_group_model.SubtreeIDs(ctx, org.ID)
		if err != nil {
			return err
		}
		if unarchived, err = slithub_group_model.DeleteDeletion(ctx, org.ID, ids); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupRestore, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"state": "pending_deletion", "due_at": rfc3339(d.DueUnix)},
			map[string]any{"state": "active", "unarchived_repositories": len(unarchived), "reason": reason})
	}); err != nil {
		return err
	}
	slithub_group_model.Reload(ctx)
	if len(unarchived) > 0 {
		repos, err := repo_model.GetRepositoriesMapByIDs(ctx, unarchived)
		if err != nil {
			log.Error("slithub group restore schedules: %v", err)
		}
		for _, r := range repos {
			if !r.UnitEnabled(ctx, unit.TypeActions) {
				continue
			}
			if err := actions_service.DetectAndHandleSchedules(ctx, r); err != nil {
				log.Error("slithub group restore schedules: %v", err)
			}
		}
	}
	return nil
}

// Purge deletes a pending group at once after the owner typed its full path (BR-ORG-01-029).
func Purge(ctx context.Context, doer *user_model.User, org *organization.Organization, confirmPath string) error {
	if err := guard(ctx, doer, org); err != nil {
		return err
	}
	if _, err := ownRow(ctx, org); err != nil {
		return err
	}
	if p := slithub_group.FullPath(org); strings.TrimSpace(confirmPath) != p {
		return refuse(util.ErrUnprocessableContent, RuleConfirmPath, "confirm_path: rule confirm_path: type the full path "+p+" to confirm")
	}
	return purge(ctx, doer, org, "owner")
}

// Get returns the group's own pending row (BR-ORG-01-028 #2).
func Get(ctx context.Context, doer *user_model.User, org *organization.Organization) (*slithub_group_model.GroupDeletion, error) {
	if doer == nil || !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
		return nil, util.ErrNotExist
	}
	d, has, err := slithub_group_model.GetDeletion(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, refuse(util.ErrNotExist, RuleNotPending, "group: rule not_pending: "+slithub_group.FullPath(org)+" is not pending deletion")
	}
	return d, nil
}

// ListPending lists every pending group for a site administrator.
func ListPending(ctx context.Context, doer *user_model.User, opts db.ListOptions) ([]*slithub_group_model.GroupDeletion, int64, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, 0, util.ErrPermissionDenied
	}
	return slithub_group_model.ListDeletions(ctx, opts)
}

// ToAPI converts a row; deleted_by only for an owner of the group or a site administrator (X8-33, A-100).
func ToAPI(ctx context.Context, doer *user_model.User, d *slithub_group_model.GroupDeletion) (*structs.SlithubGroupDeletion, error) {
	u, err := user_model.GetUserByID(ctx, d.OrgID)
	if err != nil {
		return nil, err
	}
	p, ok := grouptree.PathOf(d.OrgID)
	if !ok {
		p = u.Name
	}
	res := &structs.SlithubGroupDeletion{
		OrgID: d.OrgID, Name: u.Name, FullPath: p,
		DeletedAt: d.DeletedUnix.AsTime().UTC(), DueAt: d.DueUnix.AsTime().UTC(),
	}
	owner, err := grouprole.IsOwner(ctx, doer, d.OrgID)
	if err != nil {
		return nil, err
	}
	if owner {
		res.DeletedBy = &d.DeletedBy
	}
	return res, nil
}
