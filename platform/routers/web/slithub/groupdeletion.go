// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"time"

	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_groupdeletion "gitea.dev/services/slithub/groupdeletion"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// PendingDeletion is the banner data of a group pending deletion (BR-ORG-01-028 #2).
type PendingDeletion struct {
	Due       time.Time
	Path      string
	CanManage bool // doer is an owner of the group or of an ancestor
	Own       bool // the group has its own row; false when only an ancestor is pending
}

// pendingDeletionData sets SlithubGroupDeletion for the group home page; nil when not pending.
func pendingDeletionData(ctx *context.Context) {
	org := ctx.Org.Organization
	if org == nil || !grouptree.IsPendingDeletion(org.ID) {
		return
	}
	own := true
	d, has, err := slithub_group_model.GetDeletion(ctx, org.ID)
	if err == nil && !has {
		own = false
		for _, a := range grouptree.Ancestors(org.ID) {
			if d, has, err = slithub_group_model.GetDeletion(ctx, a); err != nil || has {
				break
			}
		}
	}
	if err != nil || !has {
		return
	}
	canManage := false
	if ctx.Doer != nil {
		canManage, _ = grouprole.IsOwner(ctx, ctx.Doer, org.ID)
	}
	ctx.Data["SlithubGroupDeletion"] = &PendingDeletion{Due: d.DueUnix.AsTime(), Path: slithub_group.FullPath(org), CanManage: canManage, Own: own}
}

// retentionData gives the danger zone the resolved groups.deletion_retention_days.
func retentionData(ctx *context.Context) {
	ctx.Data["SlithubRetentionDays"] = registry.Int(registry.KeyGroupsDeletionRetentionDays, slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser()))
}

// SoftDeleteGroup is the first delete from the settings danger zone (H1, BR-ORG-01-028 #1).
func SoftDeleteGroup(ctx *context.Context) error {
	return slithub_groupdeletion.SoftDelete(ctx, ctx.Doer, ctx.Org.Organization)
}

// RefusePendingGroup answers 409 to a state-changing request on an organisation route of a group pending deletion
// (H3, BR-ORG-01-028 #1).
func RefusePendingGroup(ctx *context.Context) {
	if ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead {
		return
	}
	name := ctx.PathParam("org")
	if name == "" {
		return
	}
	owner, err := user_model.GetUserByName(ctx, name)
	if err != nil || !organization.HasOrgOrUserVisible(ctx, owner, ctx.Doer) {
		return // the route answers as before
	}
	if slithub_group.CheckWritable(owner.ID) != nil {
		ctx.HTTPError(http.StatusConflict, ctx.Locale.TrString("slithub.groups.err_pending_deletion"))
	}
}

var ruleLocale = map[string]string{
	slithub_group.RulePendingDeletion:         "slithub.groups.err_pending_deletion",
	slithub_groupdeletion.RuleNotPending:      "slithub.groups.err_not_pending",
	slithub_groupdeletion.RulePendingAncestor: "slithub.groups.err_pending_ancestor",
	slithub_groupdeletion.RuleConfirmPath:     "slithub.groups.err_confirm_path",
}

// refuseDeletion answers a refusal of the deletion service; back is the page a 409 or 422 returns to.
func refuseDeletion(ctx *context.Context, err error, back string) {
	var re *slithub_group.RuleError
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case errors.As(err, &re) && (errors.Is(err, util.ErrAlreadyExist) || errors.Is(err, util.ErrUnprocessableContent)):
		if key, ok := ruleLocale[re.Rule]; ok {
			ctx.Flash.Error(ctx.Locale.TrString(key))
		} else {
			ctx.Flash.Error(ctx.Locale.TrString("slithub.groups.err_recreate", re.Msg))
		}
		ctx.Redirect(back)
	default:
		ctx.ServerError("slithub group deletion", err)
	}
}

// RestoreGroupPost restores a group pending deletion (BR-ORG-01-030 #1).
func RestoreGroupPost(ctx *context.Context) {
	if err := slithub_groupdeletion.Restore(ctx, ctx.Doer, ctx.Org.Organization); err != nil {
		refuseDeletion(ctx, err, ctx.Org.OrgLink)
		return
	}
	ctx.Flash.Success(ctx.Locale.TrString("slithub.groups.restored"))
	ctx.Redirect(ctx.Org.OrgLink)
}

// PurgeGroupPost deletes a group pending deletion at once after the typed path (BR-ORG-01-029).
func PurgeGroupPost(ctx *context.Context) {
	if err := slithub_groupdeletion.Purge(ctx, ctx.Doer, ctx.Org.Organization, ctx.FormString("confirm_path")); err != nil {
		refuseDeletion(ctx, err, ctx.Org.OrgLink)
		return
	}
	ctx.Flash.Success(ctx.Locale.TrString("slithub.groups.purged"))
	ctx.Redirect(setting.AppSubURL + "/")
}

// RecreateGroupPost recreates an organisation from a group_purge event (BR-ORG-01-030 #2).
func RecreateGroupPost(ctx *context.Context) {
	back := setting.AppSubURL + "/-/admin/monitor/audit_logs"
	org, err := slithub_groupdeletion.Recreate(ctx, ctx.Doer, ctx.FormInt64("event_id"))
	if err != nil {
		var re *slithub_group.RuleError
		if !errors.As(err, &re) && errors.Is(err, util.ErrPermissionDenied) {
			ctx.HTTPError(http.StatusForbidden)
			return
		}
		msg := err.Error() // rule text, or a name rule of CreateOrganization; the page is for site administrators only
		if re == nil {
			log.Error("slithub recreate group: %v", err)
		}
		ctx.Flash.Error(ctx.Locale.TrString("slithub.groups.err_recreate", msg))
		ctx.Redirect(back)
		return
	}
	ctx.Flash.Success(ctx.Locale.TrString("slithub.groups.recreated", org.Name))
	ctx.Redirect(setting.AppSubURL + "/" + org.Name)
}
