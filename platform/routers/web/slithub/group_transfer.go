// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"strings"

	"gitea.dev/models/organization"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_grouptransfer "gitea.dev/services/slithub/grouptransfer"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// transferRefused answers a refusal of a transfer as a JSON error of the fetch form; false when err is nil.
func transferRefused(ctx *context.Context, err error) bool {
	var re *slithub_group.RuleError
	switch {
	case err == nil:
		return false
	case errors.As(err, &re):
		ctx.JSONError(re.Msg)
	case errors.Is(err, util.ErrNotExist):
		ctx.JSONError("parent: rule not_found: no such group")
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.JSONError("group: rule move: you may not transfer this group")
	default:
		ctx.ServerError("TransferGroupPost", err)
	}
	return true
}

// TransferGroupPost moves the group of the settings page under the parent named by its full path, or makes it a
// top-level group when the field is empty; a parent change or conversion is queued (contract S44 4.2,
// BR-ORG-01-034).
func TransferGroupPost(ctx *context.Context) {
	group := ctx.Org.Organization
	parentPath := strings.Trim(strings.TrimSpace(ctx.FormString("new_parent")), "/")
	newName := strings.TrimSpace(ctx.FormString("new_name"))
	settings := ctx.Org.OrgLink + "/settings"

	var parent *organization.Organization
	if parentPath != "" {
		p, err := organization.GetOrgByName(ctx, grouptree.OwnerName(parentPath))
		if organization.IsErrOrgNotExist(err) || (err == nil && slithub_group.CheckVisible(ctx, ctx.Doer, p) != nil) {
			ctx.JSONError("parent: rule not_found: no group has the path " + parentPath)
			return
		} else if err != nil {
			ctx.ServerError("GetOrgByName", err)
			return
		}
		parent = p
	}
	cur := slithub_group.ToAPI(group)
	if parent != nil && cur.ParentID != 0 && parent.ID == cur.ParentID { // same parent: a rename at most
		if newName == "" {
			ctx.JSONError(ctx.Tr("slithub.groups.transfer_same_parent"))
			return
		}
		if transferRefused(ctx, slithub_group.MoveGroup(ctx, ctx.Doer, group, parent, newName)) {
			return
		}
		ctx.Flash.Success(ctx.Tr("slithub.groups.transfer_renamed", slithub_group.FullPath(group)))
		ctx.JSONRedirect(settings)
		return
	}
	if parent != nil {
		if r := slithub_ssoenforce.RefuseCreate(ctx, ctx.Data, ctx.Session, ctx.Doer, parent.AsUser()); r != nil { // D-152
			ctx.JSONError(r.Message)
			return
		}
	}
	job, err := slithub_grouptransfer.RequestTransfer(ctx, ctx.Doer, group, slithub_grouptransfer.TransferOptions{NewParent: parent, NewName: newName})
	if transferRefused(ctx, err) {
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.groups.transfer_queued", job.NewPath))
	ctx.JSONRedirect(settings)
}
