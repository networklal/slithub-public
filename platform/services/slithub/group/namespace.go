// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"

	slithub_group_model "gitea.dev/models/slithub/group"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	slithub_adminflag "gitea.dev/services/slithub/adminflag"
)

// RulePersonalNamespace is the rule of the refusal of a subgroup in a personal namespace (BR-ORG-01-001 #2).
const RulePersonalNamespace = "personal_namespace"

// CheckParentKind refuses a personal namespace as the parent of a subgroup: 404 when doer may not see owner,
// nil for an organisation, else a 422 RuleError. Read only.
func CheckParentKind(ctx context.Context, doer, owner *user_model.User) error {
	if doer == nil || !user_model.IsUserVisibleToViewer(ctx, owner, doer) {
		return util.ErrNotExist
	}
	if owner.IsOrganization() {
		return nil
	}
	return ruleErr(util.ErrUnprocessableContent, RulePersonalNamespace, owner.Name,
		"subgroup: rule personal_namespace: the personal namespace %s cannot hold subgroups", owner.Name)
}

// RuleVisibilityMode names a group level the administrator disallows.
const RuleVisibilityMode = "visibility_mode"

// CheckAllowedVisibility refuses a group level outside [service] ALLOWED_USER_VISIBILITY_MODES; a site administrator
// may still set it (BR-REPO-01-030). Groups that already have the level keep it.
func CheckAllowedVisibility(doer *user_model.User, v structs.VisibleType) error {
	known := v >= structs.VisibleTypePublic && v <= structs.VisibleTypePrivate
	if known && (doer.IsAdmin || setting.Service.AllowedUserVisibilityModesSlice.IsAllowedVisibility(v)) {
		return nil
	}
	return ruleErr(util.ErrUnprocessableContent, RuleVisibilityMode, v.String(),
		"visibility: rule visibility_mode: only site administrators may use the %s level on this instance", v.String())
}

// CheckVisibilityChange refuses giving the organisation owner visibility v when a subgroup would become more visible
// than its parent, or a direct child would be more visible than v (BR-ORG-01-015 #1). The routes check the Owner role.
func CheckVisibilityChange(ctx context.Context, owner *user_model.User, v structs.VisibleType) error {
	if !owner.IsOrganization() {
		return nil
	}
	if err := CheckAllowedVisibility(slithub_adminflag.Doer(ctx), v); err != nil {
		return err
	}
	if grouptree.IsSubgroup(owner.ID) {
		parent, err := user_model.GetUserByID(ctx, grouptree.Ancestors(owner.ID)[0])
		if err != nil {
			return err
		}
		if err := checkVisibility(v, parent.Visibility); err != nil {
			return err
		}
	}
	kind, name, err := slithub_group_model.FirstOpenChild(ctx, owner.ID, v)
	if err != nil || name == "" {
		return err
	}
	return ruleErr(util.ErrUnprocessableContent, "visibility", name,
		"visibility: rule visibility: %s %s is more visible than %s; make it %s or less visible first", kind, name, v.String(), v.String())
}
