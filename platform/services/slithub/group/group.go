// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package group creates, lists and moves subgroups and guards the paths they claim (F5).
package group

import (
	"context"
	"fmt"
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var (
	ActionGroupCreate = audit_model.Define("group_create", "Created a subgroup.")
	ActionGroupMove   = audit_model.Define("group_move", "Moved or renamed a subgroup.")
)

const tmpNameRandomLen = 8 // not a limit: length of a throw-away name that lives only inside one transaction

// CreateOptions are the inputs of CreateSubgroup; a nil Visibility takes the parent's.
type CreateOptions struct {
	Segment    string
	Visibility *structs.VisibleType
}

// RuleError is a refusal naming the rule that failed; it unwraps to a util.Err* kind for the status.
type RuleError struct {
	Kind error
	Rule string
	Arg  any
	Msg  string
}

func (e *RuleError) Error() string { return e.Msg }
func (e *RuleError) Unwrap() error { return e.Kind }

func ruleErr(kind error, rule string, arg any, format string, args ...any) error {
	return &RuleError{Kind: kind, Rule: rule, Arg: arg, Msg: fmt.Sprintf(format, args...)}
}

// fullPath is the escaped path of a group: the tree path of a subgroup, the name of a root.
func fullPath(org *organization.Organization) string {
	if p, ok := grouptree.PathOf(org.ID); ok {
		return p
	}
	return org.Name
}

// FullPath is the escaped path of a group: the tree path of a subgroup, the name of a root.
func FullPath(org *organization.Organization) string { return fullPath(org) }

// RulePendingDeletion names the refusal of a write into a group pending deletion (contract S11 4.3).
const RulePendingDeletion = "pending_deletion"

// CheckWritable refuses a write into a group that is, or lies below, a group pending deletion (409, BR-ORG-01-028 #1).
func CheckWritable(orgID int64) error {
	if !grouptree.IsPendingDeletion(orgID) {
		return nil
	}
	p, ok := grouptree.PathOf(orgID)
	if !ok {
		// shortcut: refusal path only; no caller context reaches here
		if u, err := user_model.GetUserByID(context.Background(), orgID); err == nil {
			p = u.Name
		}
	}
	return ruleErr(util.ErrAlreadyExist, RulePendingDeletion, nil,
		"group: rule pending_deletion: %s is pending deletion and read-only; restore it first", p)
}

// node is the tree row of a subgroup.
func node(orgID int64) (grouptree.Node, bool) {
	anc := grouptree.Ancestors(orgID)
	if len(anc) == 0 {
		return grouptree.Node{}, false
	}
	for _, n := range grouptree.Children(anc[0]) {
		if n.OrgID == orgID {
			return n, true
		}
	}
	return grouptree.Node{}, false
}

func maxDepth() int64 {
	return registry.Int(registry.KeyGroupsMaxDepth, slithub_setting.ScopeInstance())
}

// CanCreateSubgroup applies groups.subgroup_creation of parent to doer (D8, #3, #4).
func CanCreateSubgroup(ctx context.Context, doer *user_model.User, parent *organization.Organization) error {
	if doer == nil || !organization.HasOrgOrUserVisible(ctx, parent.AsUser(), doer) {
		return util.ErrNotExist
	}
	if err := CheckWritable(parent.ID); err != nil {
		return err
	}
	ok, err := grouprole.IsOwner(ctx, doer, parent.ID)
	if err != nil || ok {
		return err
	}
	if registry.Resolve(registry.KeyGroupsSubgroupCreation, slithub_setting.ScopeOfOrg(parent.AsUser())).Value == registry.GroupsSubgroupMaintainers {
		if ok, err = grouprole.IsMaintainer(ctx, doer, parent.ID); err != nil || ok {
			return err
		}
	}
	return ruleErr(util.ErrPermissionDenied, registry.KeyGroupsSubgroupCreation, nil,
		"subgroup: rule groups.subgroup_creation: only owners may create subgroups of %s", fullPath(parent))
}

func checkSegment(segment string) error {
	if int64(len(segment)) > registry.Int(registry.KeyGroupsSegmentMaxLength, registry.Scope{Kind: registry.ScopeInstance}) || user_model.IsUsableUsername(segment) != nil || grouptree.IsInternalName(segment) {
		return ruleErr(util.ErrUnprocessableContent, "name", segment, "name: rule name: %q is not a valid group name", segment)
	}
	return nil
}

func checkVisibility(v, parent structs.VisibleType) error {
	if v < parent {
		return ruleErr(util.ErrUnprocessableContent, "visibility", nil, "visibility: rule visibility: a subgroup cannot be more visible than its parent")
	}
	return nil
}

func checkTaken(ctx context.Context, parent *organization.Organization, segment string) error {
	repoExists, err := repo_model.IsRepositoryModelExist(ctx, parent.AsUser(), segment)
	if err != nil {
		return err
	}
	if repoExists || grouptree.HasChild(parent.ID, segment) {
		return ruleErr(util.ErrAlreadyExist, "taken", segment, "name: rule taken: %s is used by a group or repository here", segment)
	}
	return nil
}

// CheckVisible answers util.ErrNotExist when doer may not see org (X-06, R6: 404 before any other answer).
func CheckVisible(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
		return util.ErrNotExist
	}
	return nil
}

// ListSubgroups lists the children of parent that doer may see; publicOnly keeps only public children (X-04).
func ListSubgroups(ctx context.Context, doer *user_model.User, parent *organization.Organization, publicOnly bool, opts db.ListOptions) ([]*organization.Organization, int64, error) {
	if err := CheckVisible(ctx, doer, parent); err != nil {
		return nil, 0, err
	}
	return slithub_group_model.ListChildren(ctx, parent.ID, doer, publicOnly, opts)
}

// CreateSubgroup creates a subgroup of parent named opts.Segment; doer becomes its owner (D6).
func CreateSubgroup(ctx context.Context, doer *user_model.User, parent *organization.Organization, opts CreateOptions) (*organization.Organization, error) {
	if err := CanCreateSubgroup(ctx, doer, parent); err != nil {
		return nil, err
	}
	if err := checkSegment(opts.Segment); err != nil {
		return nil, err
	}
	depth := grouptree.Depth(parent.ID) + 1
	if limit := maxDepth(); int64(depth) > limit {
		return nil, ruleErr(util.ErrUnprocessableContent, registry.KeyGroupsMaxDepth, limit, "name: rule groups.max_depth: a group may be at most %d levels deep", limit)
	}
	vis := parent.Visibility
	if opts.Visibility != nil {
		if err := checkVisibility(*opts.Visibility, parent.Visibility); err != nil {
			return nil, err
		}
		vis = *opts.Visibility
	}
	if err := CheckAllowedVisibility(doer, vis); err != nil { // also an inherited level: this is a new group
		return nil, err
	}
	if err := checkTaken(ctx, parent, opts.Segment); err != nil {
		return nil, err
	}

	org := &organization.Organization{Name: "sgtmp-" + util.CryptoRandomString(tmpNameRandomLen), FullName: opts.Segment, Visibility: vis}
	newPath := fullPath(parent) + "/" + opts.Segment
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := organization.CreateOrganization(ctx, org, doer); err != nil {
			return err
		}
		if err := slithub_group_model.SetInternalName(ctx, org.ID); err != nil {
			return err
		}
		org.Name = grouptree.InternalName(org.ID)
		org.LowerName = org.Name
		// the checks above may have read a parent deleted since; the version row is held now, and a deletion raises it
		// before it removes the parent, so this read decides (X17c, A-315)
		if _, err := organization.GetOrgByID(ctx, parent.ID); err != nil {
			return err
		}
		if err := slithub_group_model.Insert(ctx, &slithub_group_model.GroupTree{OrgID: org.ID, ParentID: parent.ID, Segment: opts.Segment, Depth: depth}); err != nil {
			return err
		}
		if err := slithub_group_model.DeleteRedirect(ctx, strings.ToLower(newPath)); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupCreate, audit.ScopeFromUser(parent.AsUser()), nil,
			map[string]any{"org_id": org.ID, "full_path": newPath, "parent_id": parent.ID, "visibility": vis.String()})
	})
	if err != nil {
		return nil, err
	}
	return org, slithub_group_model.Load(ctx)
}

// MoveGroup gives a subgroup a new parent and/or segment; the old path redirects to the new one.
func MoveGroup(ctx context.Context, doer *user_model.User, group, newParent *organization.Organization, newSegment string) error {
	if doer == nil || !organization.HasOrgOrUserVisible(ctx, group.AsUser(), doer) || !organization.HasOrgOrUserVisible(ctx, newParent.AsUser(), doer) {
		return util.ErrNotExist
	}
	if ok, err := grouprole.IsOwner(ctx, doer, group.ID); err != nil {
		return err
	} else if !ok {
		return util.ErrPermissionDenied
	}
	cur, ok := node(group.ID)
	if !ok {
		return ruleErr(util.ErrUnprocessableContent, "root", nil, "group: rule root: %s is a root group and cannot be moved", group.Name)
	}
	if newParent.ID != cur.ParentID {
		if err := checkMover(ctx, doer, group, cur.ParentID, newParent.ID); err != nil {
			return err
		}
	}
	if err := CanCreateSubgroup(ctx, doer, newParent); err != nil {
		return err
	}
	if newParent.ID == group.ID || slices.Contains(grouptree.Ancestors(newParent.ID), group.ID) {
		return ruleErr(util.ErrUnprocessableContent, "cycle", nil, "parent: rule cycle: a group cannot move below itself")
	}
	if newSegment == "" {
		newSegment = cur.Segment
	}
	if err := checkSegment(newSegment); err != nil {
		return err
	}
	depth := grouptree.Depth(newParent.ID) + 1
	if limit := maxDepth(); int64(depth+grouptree.Height(group.ID)) > limit {
		return ruleErr(util.ErrUnprocessableContent, registry.KeyGroupsMaxDepth, limit, "parent: rule groups.max_depth: a group may be at most %d levels deep", limit)
	}
	if err := checkVisibility(group.Visibility, newParent.Visibility); err != nil {
		return err
	}
	if newParent.ID != cur.ParentID || !strings.EqualFold(newSegment, cur.Segment) {
		if err := checkTaken(ctx, newParent, newSegment); err != nil {
			return err
		}
	}

	oldPath := fullPath(group)
	newPath := fullPath(newParent) + "/" + newSegment
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_group_model.Move(ctx, group.ID, newParent.ID, newSegment, depth); err != nil {
			return err
		}
		if _, err := organization.GetOrgByID(ctx, newParent.ID); err != nil { // under the version row Move raised (A-315)
			return err
		}
		if err := slithub_group_model.DeleteRedirect(ctx, strings.ToLower(newPath)); err != nil {
			return err
		}
		if !strings.EqualFold(oldPath, newPath) {
			if err := slithub_group_model.AddRedirect(ctx, strings.ToLower(oldPath), group.ID); err != nil {
				return err
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupMove, audit.ScopeFromUser(group.AsUser()),
			map[string]any{"full_path": oldPath, "parent_id": cur.ParentID},
			map[string]any{"full_path": newPath, "parent_id": newParent.ID})
	})
	if err != nil {
		return err
	}
	return slithub_group_model.Load(ctx)
}

// root is the root group of the tree that holds id.
func root(id int64) int64 {
	if anc := grouptree.Ancestors(id); len(anc) > 0 {
		return anc[len(anc)-1]
	}
	return id
}

// checkMover applies A-23 to a change of parent: out of the tree needs an owner of the old parent; within one
// tree the mover owns both the old and the new parent. IsOwner is true for site administrators.
func checkMover(ctx context.Context, doer *user_model.User, group *organization.Organization, oldParent, newParent int64) error {
	ownsOld, err := grouprole.IsOwner(ctx, doer, oldParent)
	if err != nil {
		return err
	}
	if root(newParent) != root(oldParent) {
		if !ownsOld {
			return ruleErr(util.ErrPermissionDenied, "move", nil, "parent: rule move: only an owner of the current parent may move %s out of its tree", fullPath(group))
		}
		return nil
	}
	ownsNew, err := grouprole.IsOwner(ctx, doer, newParent)
	if err != nil {
		return err
	}
	if !ownsOld || !ownsNew {
		return ruleErr(util.ErrPermissionDenied, "move", nil, "parent: rule move: moving %s needs ownership of the old and the new parent", fullPath(group))
	}
	return nil
}

// ClaimRepoName refuses a repository name used by a subgroup of owner and drops a redirect on its path (D5, H12).
func ClaimRepoName(ctx context.Context, owner *user_model.User, name string) error {
	if err := CheckWritable(owner.ID); err != nil {
		return err
	}
	if grouptree.HasChild(owner.ID, name) {
		return repo_model.ErrRepoAlreadyExist{Uname: owner.Name, Name: name}
	}
	p, ok := grouptree.PathOf(owner.ID)
	if !ok {
		p = owner.Name
	}
	if err := slithub_group_model.DeleteRedirect(ctx, strings.ToLower(p+"/"+name)); err != nil {
		return err
	}
	return slithub_group_model.Load(ctx)
}

// ClaimOwnerName drops the redirects under a name a root organisation or user takes (D5, H11).
func ClaimOwnerName(ctx context.Context, newName string) error {
	if err := slithub_group_model.DeleteRedirectsUnder(ctx, strings.ToLower(newName)+"/"); err != nil {
		return err
	}
	return slithub_group_model.Load(ctx)
}

// ParseVisibility reads a visibility name; "" gives nil (the parent's).
func ParseVisibility(s string) (*structs.VisibleType, error) {
	if s == "" {
		return nil, nil
	}
	v, ok := structs.VisibilityModes[structs.VisibilityString(s)]
	if !ok {
		return nil, ruleErr(util.ErrUnprocessableContent, "visibility", s, "visibility: rule visibility: must be public, limited or private")
	}
	return &v, nil
}

// ToAPI renders a group.
func ToAPI(org *organization.Organization) *structs.SlithubGroup {
	g := &structs.SlithubGroup{
		ID: org.ID, Name: org.Name, Segment: org.Name, FullPath: fullPath(org), Depth: grouptree.Depth(org.ID),
		Visibility: org.Visibility.String(),
	}
	if n, ok := node(org.ID); ok {
		g.Segment, g.ParentID = n.Segment, n.ParentID
	}
	g.HTMLURL = setting.AppURL + g.FullPath
	return g
}
