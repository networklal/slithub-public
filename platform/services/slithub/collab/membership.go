// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	slithub_share "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/convert"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_group "gitea.dev/services/slithub/group"
)

// Membership roles and sources (BR-ORG-02-012). Shared sources get their rows with group sharing (BR-ORG-02-027).
const (
	RoleOwner      = "owner"
	RoleMaintainer = "maintainer"
	RoleMember     = "member"

	SourceInherited       = "inherited" // SourceDirect "direct" is shared with the access list (access.go)
	SourceShared          = "shared"
	SourceInheritedShared = "inherited_shared"
)

// roleName names a D8 mode; "" for none.
func roleName(m perm.AccessMode) string {
	switch {
	case m >= perm.AccessModeOwner:
		return RoleOwner
	case m >= perm.AccessModeWrite:
		return RoleMaintainer
	case m >= perm.AccessModeRead:
		return RoleMember
	}
	return ""
}

// groupPath is the full path of a subgroup, or the organisation name of a root.
func groupPath(ctx context.Context, orgID int64) (string, error) {
	if p, ok := grouptree.PathOf(orgID); ok {
		return p, nil
	}
	org, err := organization.GetOrgByID(ctx, orgID)
	if err != nil {
		return "", err
	}
	return org.Name, nil
}

// groupMode is u's D8 role in the group, ancestors included.
func groupMode(ctx context.Context, u *user_model.User, orgID int64) (perm.AccessMode, error) {
	for _, c := range []struct {
		f    func(context.Context, *user_model.User, int64) (bool, error)
		mode perm.AccessMode
	}{{grouprole.IsOwner, perm.AccessModeOwner}, {grouprole.IsMaintainer, perm.AccessModeWrite}, {grouprole.IsMember, perm.AccessModeRead}} {
		ok, err := c.f(ctx, u, orgID)
		if err != nil {
			return perm.AccessModeNone, err
		}
		if ok {
			return c.mode, nil
		}
	}
	return perm.AccessModeNone, nil
}

// ListGroupMemberships lists the memberships of a group, one row per user and holding group, to D8 members of the
// group and site administrators (BR-ORG-02-012 #2).
func ListGroupMemberships(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*api.SlithubGroupMembership, int64, error) {
	if err := visible(ctx, doer, org.ID); err != nil {
		return nil, 0, err
	}
	path, err := groupPath(ctx, org.ID)
	if err != nil {
		return nil, 0, err
	}
	if !doer.IsAdmin {
		member, err := grouprole.IsMember(ctx, doer, org.ID)
		if err != nil {
			return nil, 0, err
		}
		if !member {
			return nil, 0, refuse(util.ErrPermissionDenied, "group", "member", "only members of %s or of its parent groups view its members", path)
		}
	}
	rows, total, err := slithub_group_model.ListMemberships(ctx, org.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	paths := map[int64]string{org.ID: path}
	res := make([]*api.SlithubGroupMembership, 0, len(rows))
	for _, r := range rows {
		u, err := user_model.GetUserByID(ctx, r.UserID)
		if err != nil {
			return nil, 0, err
		}
		mode, err := grouprole.ModeIn(ctx, r.UserID, r.OrgID)
		if err != nil {
			return nil, 0, err
		}
		p, ok := paths[r.OrgID]
		if !ok {
			if p, err = groupPath(ctx, r.OrgID); err != nil {
				return nil, 0, err
			}
			paths[r.OrgID] = p
		}
		source := SourceDirect
		if r.OrgID != org.ID {
			source = SourceInherited
		}
		res = append(res, &api.SlithubGroupMembership{User: convert.ToUser(ctx, u, doer), Role: roleName(mode), Source: source, SourceGroup: p})
	}
	// BR-ORG-02-027 Rule 2, 012 #6: rows from shares follow the direct and inherited rows; paging spans both.
	shared, err := sharedMemberships(ctx, doer, org.ID)
	if err != nil {
		return nil, 0, err
	}
	direct := total
	total += int64(len(shared))
	if !opts.IsListAll() {
		skip, take := opts.GetSkipTake()
		from, to := max(0, int64(skip)-direct), min(int64(len(shared)), int64(skip+take)-direct)
		if to > from {
			shared = shared[from:to]
		} else {
			shared = nil
		}
	}
	page, err := loadShared(ctx, doer, shared)
	if err != nil {
		return nil, 0, err
	}
	return append(res, page...), total, nil
}

// sharedRow is a shared membership before its user is loaded (X12-41: only the requested page loads users).
type sharedRow struct {
	uid         int64
	key         string
	source      string
	sourceGroup string
}

// loadShared loads the users of rows and builds the API rows in the order of rows.
func loadShared(ctx context.Context, doer *user_model.User, rows []sharedRow) ([]*api.SlithubGroupMembership, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.uid)
	}
	users, err := user_model.GetUsersByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*user_model.User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	res := make([]*api.SlithubGroupMembership, 0, len(rows))
	for _, r := range rows {
		if u := byID[r.uid]; u != nil {
			res = append(res, &api.SlithubGroupMembership{User: convert.ToUser(ctx, u, doer), Role: r.key, Source: r.source, SourceGroup: r.sourceGroup})
		}
	}
	return res, nil
}

// sharedMemberships lists one row per member of each receiving group of an unexpired share of the group (source
// shared) or of an ancestor (inherited_shared), with the capped S29 role; a receiving group the doer may not see is
// named "" (contract S31 section 4.3).
func sharedMemberships(ctx context.Context, doer *user_model.User, orgID int64) ([]sharedRow, error) {
	shares, err := slithub_share.ActiveShares(ctx, slithub_share.KindGroup, append([]int64{orgID}, grouptree.Ancestors(orgID)...)...)
	if err != nil {
		return nil, err
	}
	res := make([]sharedRow, 0)
	for _, s := range shares {
		group, err := organization.GetOrgByID(ctx, s.GroupID)
		if err != nil {
			if organization.IsErrOrgNotExist(err) {
				continue
			}
			return nil, err
		}
		name := ""
		if organization.HasOrgOrUserVisible(ctx, group.AsUser(), doer) {
			if name, err = groupPath(ctx, group.ID); err != nil {
				return nil, err
			}
		}
		source := SourceShared
		if s.TargetID != orgID {
			source = SourceInheritedShared
		}
		uids := make([]int64, 0)
		if err := db.GetEngine(ctx).Table("org_user").Distinct("uid").In("org_id", append([]int64{group.ID}, grouptree.Ancestors(group.ID)...)).OrderBy("uid").Find(&uids); err != nil {
			return nil, err
		}
		// GroupRoleKey reads only ID, IsAdmin and IsRestricted (X12-41); a missing user is skipped.
		users := make([]*user_model.User, 0, len(uids))
		if len(uids) > 0 {
			if err := db.GetEngine(ctx).In("id", uids).Cols("id", "is_admin", "is_restricted").OrderBy("id").Find(&users); err != nil {
				return nil, err
			}
		}
		for _, u := range users {
			key, err := slithub_share.CappedKey(ctx, u, s)
			if err != nil {
				return nil, err
			}
			if key == "" {
				continue
			}
			res = append(res, sharedRow{uid: u.ID, key: key, source: source, sourceGroup: name})
		}
	}
	return res, nil
}

// CanAddGroupMember: visible group (else 404) and a D8 owner doer or a site administrator (else 403).
func CanAddGroupMember(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if err := visible(ctx, doer, org.ID); err != nil {
		return err
	}
	owner, err := isOwner(ctx, doer, org.ID)
	if err != nil || owner {
		return err
	}
	path, err := groupPath(ctx, org.ID)
	if err != nil {
		return err
	}
	return refuse(util.ErrPermissionDenied, "group", "owner", "only owners of %s or of a parent group add members", path)
}

// AddGroupMember adds target to the group as owner (Owners team) or member (org_user). A role lower than target's
// effective role in the group is refused with 409 and writes nothing, so the higher role stays (BR-ORG-02-012 #3).
func AddGroupMember(ctx context.Context, doer *user_model.User, org *organization.Organization, target *user_model.User, role string) (*api.SlithubGroupMembership, error) {
	if err := CanAddGroupMember(ctx, doer, org); err != nil {
		return nil, err
	}
	// BR-ORG-01-028 #1: a group pending deletion (or below one) is read-only on every path, web and REST (409).
	if err := slithub_group.CheckWritable(org.ID); err != nil {
		return nil, &RuleError{Kind: util.ErrAlreadyExist, Rule: slithub_group.RulePendingDeletion, Msg: err.Error()}
	}
	want := perm.AccessModeRead
	switch role {
	case RoleOwner:
		want = perm.AccessModeOwner
	case RoleMember:
	default:
		return nil, refuse(invalid, "group", "role", "one of owner, member")
	}
	if target.IsOrganization() {
		return nil, refuse(invalid, "group", "user", "%s is an organisation", target.Name)
	}
	if !target.IsActive || target.ProhibitLogin {
		return nil, refuse(invalid, "group", "user", "%s is not an active account", target.Name)
	}
	path, err := groupPath(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	have, err := groupMode(ctx, target, org.ID)
	if err != nil {
		return nil, err
	}
	if have > want {
		return nil, refuse(util.ErrAlreadyExist, "group", "higher_role",
			"%s already has the %s role in %s, directly or through a parent group; a lower role is not added and the higher role stays in effect",
			target.Name, roleName(have), path)
	}
	var after perm.AccessMode
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		before, err := grouprole.ModeIn(ctx, target.ID, org.ID)
		if err != nil {
			return err
		}
		if before >= want { // X10-21: the role is already held directly; nothing is written, no event
			after = before
			return nil
		}
		if want == perm.AccessModeOwner {
			owners, err := organization.GetOwnerTeam(ctx, org.ID)
			if err != nil {
				return err
			}
			if err := org_service.AddTeamMember(ctx, owners, target); err != nil {
				return err
			}
		} else if err := organization.AddOrgUser(ctx, org.ID, target.ID); err != nil {
			return err
		}
		if after, err = grouprole.ModeIn(ctx, target.ID, org.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupMemberAdd, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"user_id": target.ID, "role": roleName(before)},
			map[string]any{"user_id": target.ID, "role": roleName(after)})
	}); err != nil {
		return nil, err
	}
	return &api.SlithubGroupMembership{User: convert.ToUser(ctx, target, doer), Role: roleName(after), Source: SourceDirect, SourceGroup: path}, nil
}
