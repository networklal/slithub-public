// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share_model "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	saml_source "gitea.dev/services/auth/source/saml"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

// Invited groups, directory groups and the removals by row (contract S32 sections 4.2 to 4.4, BR-IAM-04-016).

// maxGroupLength mirrors the VARCHAR(255) name column of slithub_role_dirgroup (R9: a column width).
const maxGroupLength = 255

var (
	errGroupNotFound  = util.ErrorWrap(util.ErrNotExist, "group: rule exists: group not found")
	errGroupNoShare   = refuse(util.ErrUnprocessableContent, "group", "share", "the group holds no share of this target")
	errSourceUnknown  = refuse(util.ErrUnprocessableContent, "source", "exists", "unknown directory source")
	errGroupRequired  = refuse(util.ErrUnprocessableContent, "group", "required", "a group name is required")
	errGroupSize      = refuse(util.ErrUnprocessableContent, "group", "max_size", "at most %d characters", maxGroupLength)
	errPrincipalScope = refuse(util.ErrUnprocessableContent, "principal", "scope", "groups are assigned on an organisation or a repository")
)

// shareOf is the unexpired share of the target with the group (repository share for a repository target, group
// share for an organisation target), nil when none.
func shareOf(ctx context.Context, s Scope, groupID int64) (*slithub_share_model.Share, error) {
	kind := slithub_share_model.KindGroup
	if s.Kind == slithub_role_model.ScopeRepo {
		kind = slithub_share_model.KindRepo
	}
	shares, err := slithub_share_model.ActiveShares(ctx, kind, s.ID)
	if err != nil {
		return nil, err
	}
	for _, sh := range shares {
		if sh.GroupID == groupID {
			return sh, nil
		}
	}
	return nil, nil
}

// assignRow writes the principal's role at the target in one transaction and records role_assign; pid runs inside
// the transaction and returns the principal ID and the extra audit fields.
func assignRow(ctx context.Context, doer *user_model.User, s Scope, ptype string, ref RoleRef, full bool, g slithub_role_model.Grant,
	pid func(ctx context.Context) (int64, map[string]any, error),
) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		principalID, extra, err := pid(ctx)
		if err != nil {
			return err
		}
		cur, err := slithub_role_model.GetAssignment(ctx, s.Kind, s.ID, ptype, principalID)
		if err != nil {
			return err
		}
		if err := checkCapPrev(ctx, full, g, roleString(cur)); err != nil {
			return err
		}
		prev, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
			TargetType: s.Kind, TargetID: s.ID, PrincipalType: ptype, PrincipalID: principalID,
			RoleKey: ref.Key, RoleID: ref.ID, CreatedBy: doer.ID,
		})
		if err != nil {
			return err
		}
		before, after := assignFields(roleString(prev), s, ptype, principalID), assignFields(ref.String(), s, ptype, principalID)
		for k, v := range extra {
			if before != nil {
				before[k] = v
			}
			after[k] = v
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleAssign, auditScope(ctx, s), before, after)
	})
}

// assignGroup gives an invited group (the receiving group of a share of the target) the role (contract S32 4.3).
func assignGroup(ctx context.Context, doer *user_model.User, s Scope, groupID int64, ref RoleRef, row slithub_role_model.Row, full bool, g slithub_role_model.Grant) error {
	if s.Kind != slithub_role_model.ScopeOrg && s.Kind != slithub_role_model.ScopeRepo {
		return errPrincipalScope
	}
	grp, err := organization.GetOrgByID(ctx, groupID)
	if err != nil {
		if organization.IsErrOrgNotExist(err) {
			return errGroupNotFound
		}
		return err
	}
	if !organization.HasOrgOrUserVisible(ctx, grp.AsUser(), doer) {
		return errGroupNotFound
	}
	sh, err := shareOf(ctx, s, groupID)
	if err != nil {
		return err
	}
	if sh == nil {
		return errGroupNoShare
	}
	if maxRow, ok := slithub_role_model.Predefined(sh.MaxRole); ok && !row.Within(maxRow) { // X13-14, A-138
		return refuse(util.ErrUnprocessableContent, "role", "share_cap", "the role is above the share maximum role %s", sh.MaxRole)
	}
	return assignRow(ctx, doer, s, slithub_role_model.PrincipalGroup, ref, full, g, func(context.Context) (int64, map[string]any, error) {
		return groupID, nil, nil
	})
}

// MappableSource returns the active LDAP or SAML source with the name, errSourceUnknown otherwise. A SAML source of
// another organisation (saml Source.OrgID neither 0 nor orgID) answers as an unknown one (X13-51, D-169).
func MappableSource(ctx context.Context, name string, orgID int64) (*auth_model.Source, error) {
	src, has, err := db.Get[auth_model.Source](ctx, builder.Eq{"name": strings.TrimSpace(name)})
	if err != nil {
		return nil, err
	}
	if !has || !src.IsActive || (src.Type != auth_model.LDAP && src.Type != auth_model.DLDAP && src.Type != auth_model.SAML) {
		return nil, errSourceUnknown
	}
	if !ownSource(src, orgID) {
		return nil, errSourceUnknown // D-169: no oracle for the source names of other organisations
	}
	return src, nil
}

// ownSource reports whether src is an instance source (LDAP, or SAML with OrgID 0) or a SAML source of orgID.
func ownSource(src *auth_model.Source, orgID int64) bool {
	if src.Type != auth_model.SAML {
		return true
	}
	c, ok := src.Cfg.(*saml_source.Source)
	return ok && (c.OrgID == 0 || c.OrgID == orgID)
}

// MappableSources lists the active LDAP and SAML sources an organisation may map (the page's select): instance
// sources and the organisation's own SAML sources.
func MappableSources(ctx context.Context, orgID int64) ([]*auth_model.Source, error) {
	rows := make([]*auth_model.Source, 0)
	if err := db.GetEngine(ctx).Where(builder.Eq{"is_active": true}.And(builder.In("type", auth_model.LDAP, auth_model.DLDAP, auth_model.SAML))).
		OrderBy("name").Find(&rows); err != nil {
		return nil, err
	}
	out := rows[:0]
	for _, src := range rows {
		if ownSource(src, orgID) {
			out = append(out, src)
		}
	}
	return out, nil
}

// assignDirGroup maps a directory group to the role at the target (contract S32 4.4); it returns the group.
func assignDirGroup(ctx context.Context, doer *user_model.User, s Scope, p Principal, ref RoleRef, full bool, g slithub_role_model.Grant) (*slithub_role_model.DirGroup, error) {
	if s.Kind != slithub_role_model.ScopeOrg && s.Kind != slithub_role_model.ScopeRepo {
		return nil, errPrincipalScope
	}
	orgID, err := orgOf(ctx, s)
	if err != nil {
		return nil, err
	}
	src, err := MappableSource(ctx, p.SourceName, orgID)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(p.Group)
	if name == "" {
		return nil, errGroupRequired
	}
	if utf8.RuneCountInString(name) > maxGroupLength {
		return nil, errGroupSize
	}
	var dg *slithub_role_model.DirGroup
	err = assignRow(ctx, doer, s, slithub_role_model.PrincipalDirGroup, ref, full, g, func(ctx context.Context) (int64, map[string]any, error) {
		var err error
		if dg, err = slithub_role_model.GetOrCreateDirGroup(ctx, src.ID, name, doer.ID); err != nil {
			return 0, nil, err
		}
		return dg.ID, map[string]any{"source_id": src.ID, "group": dg.Name}, nil
	})
	return dg, err
}

// AssignDirGroup is Assign for a directory group; it returns the written assignment.
func AssignDirGroup(ctx context.Context, doer *user_model.User, s Scope, source, group string, ref RoleRef) (*slithub_role_model.Assignment, error) {
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return nil, err
	}
	row, err := rowAt(ctx, s, ref)
	if err != nil {
		return nil, err
	}
	if err := checkCap(full, g, row); err != nil {
		return nil, err
	}
	dg, err := assignDirGroup(ctx, doer, s, Principal{Type: slithub_role_model.PrincipalDirGroup, SourceName: source, Group: group}, ref, full, g)
	if err != nil {
		return nil, err
	}
	return slithub_role_model.GetAssignment(ctx, s.Kind, s.ID, slithub_role_model.PrincipalDirGroup, dg.ID)
}

// inScope reports whether an assignment's target belongs to the scope: the organisation and its repositories, the
// repository, or anything for the instance.
func inScope(ctx context.Context, s Scope, a *slithub_role_model.Assignment) bool {
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		if a.TargetType == slithub_role_model.ScopeOrg {
			return a.TargetID == s.ID
		}
		r, err := repo_model.GetRepositoryByID(ctx, a.TargetID)
		return err == nil && r.OwnerID == s.ID
	case slithub_role_model.ScopeRepo:
		return a.TargetType == slithub_role_model.ScopeRepo && a.TargetID == s.ID
	}
	return true
}

func deleteRow(ctx context.Context, doer *user_model.User, s Scope, a *slithub_role_model.Assignment) error {
	if a.PrincipalType == slithub_role_model.PrincipalTeam && a.TargetType == slithub_role_model.ScopeRepo {
		if err := mayChangeTeamAccess(ctx, doer, s); err != nil { // D-147: a repository-scope team row
			return err
		}
	}
	if err := slithub_role_model.DeleteAssignmentByID(ctx, a.ID); err != nil {
		return err
	}
	if a.PrincipalType == slithub_role_model.PrincipalDirGroup {
		if err := slithub_role_model.DeleteDirGroupIfUnused(ctx, a.PrincipalID); err != nil {
			return err
		}
	}
	ts := Scope{Kind: a.TargetType, ID: a.TargetID}
	return slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, auditScope(ctx, s), assignFields(roleString(a), ts, a.PrincipalType, a.PrincipalID),
		assignFields("none", ts, a.PrincipalType, a.PrincipalID))
}

// UnassignByID removes one assignment row of the scope (contract S32 4.2, the page's "Remove"); a row of another
// role than ref is not found (X13-26).
func UnassignByID(ctx context.Context, doer *user_model.User, s Scope, ref RoleRef, id int64) error {
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		a, err := slithub_role_model.GetAssignmentByID(ctx, id)
		if err != nil {
			return err
		}
		if a == nil || !inScope(ctx, s, a) || a.RoleKey != ref.Key || a.RoleID != ref.ID {
			return errAssignmentMissing
		}
		if a.TargetType == slithub_role_model.ScopeInstance && a.RoleID == 0 && a.RoleKey == slithub_role_model.KeyInstanceOwnerMark {
			return errMarkByRow // BR-IAM-04-017: the mark changes only through AssignInstance and UnassignInstance
		}
		if err := checkCapPrev(ctx, full, g, roleString(a)); err != nil {
			return err
		}
		return deleteRow(ctx, doer, s, a)
	})
}

// UnassignAll removes every role of a user or team on the organisation and its repositories (016 Rule 5); one
// refusal aborts all.
func UnassignAll(ctx context.Context, doer *user_model.User, orgID int64, p Principal) error {
	s := OrgScope(orgID)
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return err
	}
	var pid int64
	if p.Type == slithub_role_model.PrincipalUser {
		u, err := user_model.GetUserByName(ctx, p.Name)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				return errUserNotFound
			}
			return err
		}
		pid = u.ID
	} else {
		t, err := loadTeam(ctx, s, p.TeamID)
		if err != nil {
			return err
		}
		pid = t.ID
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		rows := make([]*slithub_role_model.Assignment, 0)
		cond := builder.Eq{"principal_type": p.Type, "principal_id": pid}.And(builder.Or(
			builder.Eq{"target_type": slithub_role_model.ScopeOrg, "target_id": orgID},
			builder.Eq{"target_type": slithub_role_model.ScopeRepo}.And(builder.In("target_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": orgID})))))
		if err := db.GetEngine(ctx).Where(cond).OrderBy("id").Find(&rows); err != nil {
			return err
		}
		for _, a := range rows {
			if err := checkCapPrev(ctx, full, g, roleString(a)); err != nil {
				return err
			}
			if err := deleteRow(ctx, doer, s, a); err != nil {
				return err
			}
		}
		return nil
	})
}

// CanAssign reports whether doer may assign roles at the scope: site administrators, organisation owners,
// repository administrators and holders of assign_roles there (contract S32 4.7).
func CanAssign(ctx context.Context, doer *user_model.User, s Scope) bool {
	_, _, err := mayAssign(ctx, doer, s)
	return err == nil
}

// GetRole returns one predefined or custom role visible at the scope (016 Rule 5).
func GetRole(ctx context.Context, s Scope, ref RoleRef) (*api.SlithubRole, error) {
	if ref.ID <= 0 {
		r, ok := slithub_role_model.Predefined(ref.Key)
		if !ok {
			return nil, slithub_role_model.ErrRoleNotExist
		}
		return ToAPIRow(r), nil
	}
	if _, err := rowAt(ctx, s, ref); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) {
			return nil, slithub_role_model.ErrRoleNotExist
		}
		return nil, err
	}
	c, err := slithub_role_model.GetRole(ctx, ref.ID)
	if err != nil {
		return nil, err
	}
	return ToAPI(c), nil
}
