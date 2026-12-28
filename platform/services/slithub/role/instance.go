// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionInstanceOwnerSet records a change of the instance-owner mark (contract S37 section 3, BR-IAM-04-017).
var ActionInstanceOwnerSet = audit_model.Define("instance_owner_set", "Changed the instance owner mark.")

var (
	errInstanceAssignable = refuse(util.ErrUnprocessableContent, "role", "instance_assignable", "at instance scope only security_manager, a custom instance role based on it, and owner (the instance owner mark) are assignable")
	errInstanceSelf       = refuse(util.ErrPermissionDenied, "role", "self_assign", "a role or the mark is not assigned to oneself")
	errMarkSiteAdmin      = refuse(util.ErrUnprocessableContent, "assignee", "site_admin", "the instance owner mark is given to a site administrator only")
	errMarkedDoer         = refuse(util.ErrPermissionDenied, "role", "instance_owner_mark", "only an unmarked site administrator sets or removes the instance owner mark")
	errMarkByRow          = refuse(util.ErrPermissionDenied, "role", "instance_owner_mark", "the instance owner mark is set or removed only through admin/roles/owner/users/{username}")
)

// instanceRef checks that ref may be held at instance scope and reports whether it is the instance-owner mark.
func instanceRef(ctx context.Context, ref RoleRef) (mark bool, err error) {
	if ref.ID > 0 {
		r, err := slithub_role_model.GetRole(ctx, ref.ID)
		if err != nil {
			return false, err
		}
		if r.Scope != slithub_role_model.ScopeInstance || r.BaseRole != slithub_role_model.KeySecurityManager {
			return false, errInstanceAssignable
		}
		return false, nil
	}
	switch ref.Key {
	case slithub_role_model.KeySecurityManager:
		return false, nil
	case slithub_role_model.KeyInstanceOwnerMark:
		return true, nil
	}
	return false, errInstanceAssignable
}

// AssignInstance gives the user an instance-scope security manager role or the instance-owner mark (009, 017).
// shortcut: one instance row per user (the assignment's unique key); the mark replaces an instance security manager
// row of the same user and the other way round; either replacement is a mark change (marked doer refused) and records
// instance_owner_set and the role_assign or role_unassign of the security manager row.
func AssignInstance(ctx context.Context, doer *user_model.User, ref RoleRef, username string) error {
	return instanceAssignment(ctx, doer, ref, username, true)
}

// UnassignInstance removes the referenced instance-scope row of the user; 404 when he does not hold it.
func UnassignInstance(ctx context.Context, doer *user_model.User, ref RoleRef, username string) error {
	return instanceAssignment(ctx, doer, ref, username, false)
}

func instanceAssignment(ctx context.Context, doer *user_model.User, ref RoleRef, username string, assign bool) error {
	if doer == nil || !doer.IsAdmin {
		return errAssignRoles
	}
	if isAuditor(ctx, doer) {
		return errAuditorDoer
	}
	mark, err := instanceRef(ctx, ref)
	if err != nil {
		return err
	}
	u, err := user_model.GetUserByName(ctx, username)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return errUserNotFound
		}
		return err
	}
	if assign {
		if err := checkAssignee(ctx, u); err != nil {
			return err
		}
	}
	if u.ID == doer.ID {
		return errInstanceSelf
	}
	if mark && assign && !u.IsAdmin {
		return errMarkSiteAdmin
	}
	s := InstanceScope()
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := slithub_role_model.GetAssignment(ctx, s.Kind, 0, slithub_role_model.PrincipalUser, u.ID)
		if err != nil {
			return err
		}
		prevMark := cur != nil && cur.RoleID == 0 && cur.RoleKey == slithub_role_model.KeyInstanceOwnerMark
		// The mark changes when it is the referenced role or when an assignment replaces it (one row per user).
		if mark || (assign && prevMark) {
			marked, err := slithub_role_model.HasMark(ctx, doer.ID)
			if err != nil {
				return err
			}
			if marked {
				return errMarkedDoer
			}
		}
		if assign {
			if _, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
				TargetType: s.Kind, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: u.ID,
				RoleKey: ref.Key, RoleID: ref.ID, CreatedBy: doer.ID,
			}); err != nil {
				return err
			}
		} else {
			if cur == nil || roleString(cur) != ref.String() {
				return errAssignmentMissing
			}
			if _, err := slithub_role_model.DeleteAssignment(ctx, s.Kind, 0, slithub_role_model.PrincipalUser, u.ID); err != nil {
				return err
			}
		}
		if mark || (assign && prevMark) {
			if err := slithub_audit.RecordTx(ctx, doer, ActionInstanceOwnerSet, audit.ScopeSystem(),
				map[string]any{"user_id": u.ID, "instance_owner": prevMark}, map[string]any{"user_id": u.ID, "instance_owner": mark && assign}); err != nil {
				return err
			}
		}
		if mark {
			if assign && cur != nil && !prevMark { // the mark replaced an instance security manager row
				return slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, audit.ScopeSystem(),
					assignFields(roleString(cur), s, slithub_role_model.PrincipalUser, u.ID), assignFields("none", s, slithub_role_model.PrincipalUser, u.ID))
			}
			return nil
		}
		if assign {
			return slithub_audit.RecordTx(ctx, doer, ActionRoleAssign, audit.ScopeSystem(),
				assignFields(roleString(cur), s, slithub_role_model.PrincipalUser, u.ID), assignFields(ref.String(), s, slithub_role_model.PrincipalUser, u.ID))
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, audit.ScopeSystem(),
			assignFields(ref.String(), s, slithub_role_model.PrincipalUser, u.ID), assignFields("none", s, slithub_role_model.PrincipalUser, u.ID))
	})
}

// barredFor reports whether a marked instance owner loses the administrator authority at s (017 hook 5).
func barredFor(ctx context.Context, doer *user_model.User, s Scope) bool {
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		return slithub_role_model.BarredInstanceOwner(ctx, doer, s.ID)
	case slithub_role_model.ScopeRepo:
		return s.Repo != nil && slithub_role_model.BarredInstanceOwner(ctx, doer, s.Repo.OwnerID)
	}
	return false
}
