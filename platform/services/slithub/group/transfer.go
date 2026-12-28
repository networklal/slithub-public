// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"slices"

	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
)

// TransferPlan is a checked parent change or conversion (contract S44 4.2).
type TransferPlan struct {
	OldParentID, NewParentID int64
	NewName                  string // segment below the new parent, or the top-level name
	OldPath, NewPath         string
}

// CheckTransfer runs every check of a parent change or conversion of group; newParent nil asks for a top-level
// group. A rename below the same parent is MoveGroup, not a transfer (BR-ORG-01-034, A-23).
func CheckTransfer(ctx context.Context, doer *user_model.User, group, newParent *organization.Organization, newName string) (*TransferPlan, error) {
	if doer == nil || !organization.HasOrgOrUserVisible(ctx, group.AsUser(), doer) ||
		(newParent != nil && !organization.HasOrgOrUserVisible(ctx, newParent.AsUser(), doer)) {
		return nil, util.ErrNotExist
	}
	if err := CheckWritable(group.ID); err != nil {
		return nil, err
	}
	if newParent != nil {
		if err := CheckWritable(newParent.ID); err != nil {
			return nil, err
		}
	}
	cur, isSub := node(group.ID)
	plan := &TransferPlan{OldParentID: cur.ParentID, OldPath: fullPath(group)}
	switch {
	case !isSub && newParent == nil:
		return nil, ruleErr(util.ErrUnprocessableContent, "root", nil, "group: rule root: %s is already a top-level group; rename it with orgs/{org}/rename", group.Name)
	case newParent == nil: // subgroup to top-level
		if ok, err := grouprole.IsOwner(ctx, doer, cur.ParentID); err != nil {
			return nil, err
		} else if !ok {
			return nil, ruleErr(util.ErrPermissionDenied, "move", nil, "parent: rule move: only an owner of the current parent may make %s a top-level group", plan.OldPath)
		}
		if !doer.CanCreateOrganization() {
			return nil, ruleErr(util.ErrPermissionDenied, "create_org", nil, "group: rule create_org: you may not create top-level groups")
		}
	default: // a top-level group or a subgroup gets a new parent
		if ok, err := grouprole.IsOwner(ctx, doer, group.ID); err != nil {
			return nil, err
		} else if !ok {
			return nil, ruleErr(util.ErrPermissionDenied, "move", nil, "group: rule move: only an owner of %s may transfer it", plan.OldPath)
		}
		if isSub && newParent.ID != cur.ParentID {
			if err := checkMover(ctx, doer, group, cur.ParentID, newParent.ID); err != nil {
				return nil, err
			}
		}
	}
	if newParent == nil {
		name := newName
		if name == "" {
			name = cur.Segment
		}
		if err := checkTopLevelName(ctx, group.ID, name); err != nil {
			return nil, err
		}
		plan.NewName, plan.NewPath = name, name
		return plan, nil
	}
	segment := newName
	if segment == "" {
		segment = cur.Segment
		if !isSub {
			segment = group.Name
		}
	}
	if err := checkTarget(ctx, doer, group, newParent, segment, true); err != nil {
		return nil, err
	}
	plan.NewParentID, plan.NewName, plan.NewPath = newParent.ID, segment, fullPath(newParent)+"/"+segment
	return plan, nil
}

// checkTarget applies the rules of a new parent: subgroup creation (only with checkCreate), cycle, depth,
// visibility, segment and name.
func checkTarget(ctx context.Context, doer *user_model.User, group, target *organization.Organization, segment string, checkCreate bool) error {
	if checkCreate {
		if err := CanCreateSubgroup(ctx, doer, target); err != nil {
			return err
		}
	}
	if target.ID == group.ID || slices.Contains(grouptree.Ancestors(target.ID), group.ID) {
		return ruleErr(util.ErrUnprocessableContent, "cycle", nil, "parent: rule cycle: a group cannot move below itself")
	}
	if limit := maxDepth(); int64(grouptree.Depth(target.ID)+1+grouptree.Height(group.ID)) > limit {
		return ruleErr(util.ErrUnprocessableContent, registry.KeyGroupsMaxDepth, limit, "parent: rule groups.max_depth: a group may be at most %d levels deep", limit)
	}
	if err := checkVisibility(group.Visibility, target.Visibility); err != nil {
		return err
	}
	if err := checkSegment(segment); err != nil {
		return err
	}
	return checkTaken(ctx, target, segment)
}

// checkTopLevelName applies the rules of a top-level name to the group orgID.
func checkTopLevelName(ctx context.Context, orgID int64, name string) error {
	if err := user_model.IsUsableUsername(name); err != nil {
		return ruleErr(util.ErrUnprocessableContent, "name", name, "name: rule name: %q is not a valid group name", name)
	}
	if taken, err := user_model.IsUserExist(ctx, orgID, name); err != nil {
		return err
	} else if taken {
		return ruleErr(util.ErrAlreadyExist, "taken", name, "name: rule taken: %s is used by a user or organisation", name)
	}
	return nil
}

// IsGone reports whether err of organization.GetOrgByID means that the organisation does not exist.
func IsGone(err error) bool { return organization.IsErrOrgNotExist(err) || user_model.IsErrUserNotExist(err) }

// CheckResume checks a job that already ran a step against its stored target, never the live parent
// (contract S44 section 2 "Reading (resume)"). Ownership is not checked again.
func CheckResume(ctx context.Context, job *grouptransfer_model.Job) error {
	group, err := organization.GetOrgByID(ctx, job.OrgID)
	if IsGone(err) {
		return ruleErr(util.ErrNotExist, "not_found", nil, "group: rule not_found: the group no longer exists")
	} else if err != nil {
		return err
	}
	if err := CheckWritable(group.ID); err != nil {
		return err
	}
	if job.NewParentID == 0 {
		return checkTopLevelName(ctx, group.ID, job.NewName)
	}
	target, err := organization.GetOrgByID(ctx, job.NewParentID)
	if IsGone(err) {
		return ruleErr(util.ErrNotExist, "not_found", nil, "parent: rule not_found: the new parent no longer exists")
	} else if err != nil {
		return err
	}
	if err := CheckWritable(target.ID); err != nil {
		return err
	}
	return checkTarget(ctx, nil, group, target, job.NewName, false)
}
