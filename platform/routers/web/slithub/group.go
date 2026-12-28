// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package slithub holds the slithub web pages and the helpers that upstream pages call through tagged hooks.
package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplNewSubgroup templates.TplName = "slithub/group/new"

// refuse answers a refusal of CanCreateSubgroup or CreateSubgroup that is not a form error; false when err is nil.
func refuse(ctx *context.Context, err error) bool {
	var re *slithub_group.RuleError
	switch {
	case err == nil:
		return false
	case slithub_ratelimit.RespondWeb(ctx, err): // group_create refused (A-40, X4-24)
	case errors.As(err, &re) && re.Rule == registry.KeyGroupsSubgroupCreation:
		ctx.HTTPError(http.StatusForbidden, ctx.Locale.TrString("slithub.groups.err_owners_only"))
	case errors.As(err, &re) && re.Rule == slithub_group.RulePersonalNamespace:
		ctx.HTTPError(http.StatusUnprocessableEntity, ctx.Locale.TrString("slithub.groups.err_personal_namespace"))
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
	default:
		ctx.ServerError("slithub subgroup", err)
	}
	return true
}

func showForm(ctx *context.Context, segment, visibility string) {
	org := ctx.Org.Organization
	ctx.Data["Title"] = ctx.Locale.TrString("slithub.groups.new_subgroup")
	ctx.Data["segment"] = segment
	if visibility == "" {
		visibility = org.Visibility.String()
	}
	if v, ok := structs.VisibilityModes[structs.VisibilityString(visibility)]; ok {
		visibility = VisibilityData(ctx, v).String()
	}
	ctx.Data["visibility"] = visibility
	ctx.Data["SlithubSegmentMaxLen"] = registry.Int(registry.KeyGroupsSegmentMaxLength, registry.Scope{Kind: registry.ScopeInstance})
	ctx.HTML(http.StatusOK, tplNewSubgroup)
}

// NewSubgroup shows the form; only CanCreateSubgroup applies, not the depth check.
func NewSubgroup(ctx *context.Context) {
	if refuse(ctx, slithub_group.CanCreateSubgroup(ctx, ctx.Doer, ctx.Org.Organization)) {
		return
	}
	showForm(ctx, "", "")
}

// NewSubgroupPost creates the subgroup and redirects to its full path.
func NewSubgroupPost(ctx *context.Context) {
	segment, visibility := ctx.FormString("segment"), ctx.FormString("visibility")
	vis, err := slithub_group.ParseVisibility(visibility)
	var org *organization.Organization
	if err == nil {
		org, err = slithub_group.CreateSubgroup(ctx, ctx.Doer, ctx.Org.Organization, slithub_group.CreateOptions{Segment: segment, Visibility: vis})
	}
	if err == nil {
		p, _ := grouptree.PathOf(org.ID)
		ctx.Redirect(setting.AppSubURL + "/" + p)
		return
	}
	var re *slithub_group.RuleError
	if errors.As(err, &re) && re.Rule == slithub_group.RuleVisibilityMode {
		ctx.Flash.Error(re.Msg, true)
		showForm(ctx, segment, visibility)
		return
	}
	if errors.As(err, &re) {
		key := ""
		switch re.Rule {
		case "name":
			key = "slithub.groups.err_name"
		case registry.KeyGroupsMaxDepth:
			key = "slithub.groups.err_max_depth"
		case "visibility":
			key = "slithub.groups.err_visibility"
			if re.Arg != nil {
				key = "slithub.groups.err_visibility_value"
			}
		case "taken":
			key = "slithub.groups.err_taken"
		}
		if key != "" {
			if re.Arg != nil {
				ctx.Flash.Error(ctx.Locale.TrString(key, re.Arg), true)
			} else {
				ctx.Flash.Error(ctx.Locale.TrString(key), true)
			}
			showForm(ctx, segment, visibility)
			return
		}
	}
	refuse(ctx, err)
}

// RefusePersonalNamespace answers the subgroup form of a user name: 422 when the doer may see the user, else 404;
// unknown names and organisations pass to OrgAssignment (BR-ORG-01-001 #2).
func RefusePersonalNamespace(ctx *context.Context) {
	owner, err := user_model.GetUserByName(ctx, ctx.PathParam("org"))
	if user_model.IsErrUserNotExist(err) || (err == nil && owner.IsOrganization()) {
		return
	}
	if err != nil {
		ctx.ServerError("slithub personal namespace", err)
		return
	}
	refuse(ctx, slithub_group.CheckParentKind(ctx, ctx.Doer, owner))
}

// VisibilityData marks the group levels the doer may not choose for the forms (BR-REPO-01-030) and returns the level
// to preselect: preferred when allowed, else the most restrictive allowed one.
func VisibilityData(ctx *context.Context, preferred structs.VisibleType) structs.VisibleType {
	allowed := preferred
	for _, l := range []struct {
		key string
		v   structs.VisibleType
	}{{"SlithubNoPublic", structs.VisibleTypePublic}, {"SlithubNoLimited", structs.VisibleTypeLimited}, {"SlithubNoPrivate", structs.VisibleTypePrivate}} {
		off := slithub_group.CheckAllowedVisibility(ctx.Doer, l.v) != nil
		ctx.Data[l.key] = off
		if !off && slithub_group.CheckAllowedVisibility(ctx.Doer, preferred) != nil {
			allowed = l.v
		}
	}
	return allowed
}

// RefuseVisibility writes the JSON error of a refused visibility change of the settings page and returns true;
// false when the change is allowed (BR-ORG-01-015 #1).
func RefuseVisibility(ctx *context.Context, v structs.VisibleType) bool {
	err := slithub_group.CheckVisibilityChange(ctx, ctx.Org.Organization.AsUser(), v)
	var re *slithub_group.RuleError
	switch {
	case err == nil:
		// BR-ORG-02-027 Rule 4: a change that would break a share of a project is refused (contract X17 4.6)
		if err := slithub_invite.CheckGroupVisibilityChange(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), v); err != nil {
			ShareRefused(ctx, err, "slithub.share.refused_visibility")
			return true
		}
		return false
	case errors.As(err, &re) && re.Rule == slithub_group.RuleVisibilityMode:
		ctx.JSONError(re.Msg)
	case errors.As(err, &re) && re.Rule == "visibility" && re.Arg != nil:
		ctx.JSONError(ctx.Locale.TrString("slithub.groups.err_child_more_open", re.Arg))
	case errors.As(err, &re) && re.Rule == "visibility":
		ctx.JSONError(ctx.Locale.TrString("slithub.groups.err_visibility"))
	default:
		ctx.ServerError("slithub visibility", err)
	}
	return true
}

// HomeData tells the organisation page whether to show "New subgroup" (H13).
func HomeData(ctx *context.Context) {
	ctx.Data["SlithubCanCreateSubgroup"] = ctx.Org.Organization != nil && slithub_group.CanCreateSubgroup(ctx, ctx.Doer, ctx.Org.Organization) == nil
	pendingDeletionData(ctx) // BR-ORG-01-028 #2
}

// SettingsData gives the organisation settings page the resolved groups.subgroup_creation (H14).
func SettingsData(ctx *context.Context) {
	ctx.Data["SlithubSubgroupCreation"] = registry.Resolve(registry.KeyGroupsSubgroupCreation, slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())).Value
	retentionData(ctx)     // BR-ORG-01-028 #2
	transferStateData(ctx) // BR-ORG-01-034 H-05
}

// SaveSettings stores the form's subgroup_creation at org scope when it changes; on error it flashes,
// redirects to the settings page and returns true (H14).
func SaveSettings(ctx *context.Context) bool {
	v := ctx.FormString("subgroup_creation")
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	if v == "" || registry.Resolve(registry.KeyGroupsSubgroupCreation, s).Value == v {
		return false
	}
	if _, err := slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyGroupsSubgroupCreation, v); err != nil {
		if !errors.Is(err, util.ErrAlreadyExist) && !errors.Is(err, util.ErrPermissionDenied) &&
			!errors.Is(err, util.ErrUnprocessableContent) && !errors.Is(err, util.ErrNotExist) {
			ctx.ServerError("SaveSettings", err)
			return true
		}
		ctx.Flash.Error(ctx.Locale.TrString("slithub.groups.err_setting")) // X-10: no service text reaches the page
		ctx.Redirect(ctx.Org.OrgLink + "/settings")
		return true
	}
	return false
}

// RedirectMoved answers an old path of a moved group (D4a, H16): sign-in for anonymous callers,
// 301 for those who may see the group, else 404.
func RedirectMoved(ctx *context.Context) {
	moved := grouptree.MovedFrom(ctx.Req.Context())
	if moved == nil || slithub_ratelimit.IsGitRoute(ctx.Req) { // Git and LFS serve the old path in place // slithub: BR-REPO-01-017
		return
	}
	if ctx.Doer == nil {
		ctx.Redirect(middleware.RedirectLinkUserLogin(ctx.Req))
		return
	}
	target, err := user_model.GetUserByID(ctx, moved.OrgID)
	if err == nil && organization.HasOrgOrUserVisible(ctx, target, ctx.Doer) {
		ctx.Redirect(moved.Location, http.StatusMovedPermanently)
		return
	}
	if err != nil && !user_model.IsErrUserNotExist(err) {
		ctx.ServerError("slithub moved group", err)
		return
	}
	ctx.NotFound(nil)
}
