// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"errors"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm" // slithub: BR-MIG-04-015
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/internal/rolexpiry"
)

// SetCollaboratorRole gives user a role on repo from the collaborator page or the collaborator API (001 #1):
// a predefined key the upstream modes do not express, or a custom role ID visible at the repository.
func SetCollaboratorRole(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, key string, roleID int64) error {
	s := RepoScope(repo)
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return err
	}
	ref := RoleRef{Key: key, ID: roleID}
	row, err := rowAt(ctx, s, ref)
	if err != nil {
		return err
	}
	if err := checkCap(full, g, row); err != nil {
		return err
	}
	if err := checkAssignee(ctx, u); err != nil {
		return err
	}
	return assignUser(ctx, doer, s, u, ref, row, full, g)
}

// ClearCollaboratorRole removes the role row of user on repo and runs upstream, the upstream change or deletion of the
// collaboration row, in the same transaction (X12-31, X12-33): an error of upstream rolls the role row back. Without a
// role row it neither calls upstream nor writes anything. It records role_unassign when a row was removed. It reports
// whether user has a collaboration row and whether a role row was removed.
// shortcut: upstream's audit.Record and notifications run inside the outer transaction of clearRole, so a failure of
// the final RecordTx rolls them back with the role row; only notifications already sent leave the process (X13-02).
func ClearCollaboratorRole(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, upstream func(context.Context) error) (isCollab, removed bool, err error) {
	return clearRole(ctx, doer, repo, u, upstream, true)
}

func init() { rolexpiry.ExpireCollaboratorRole = expireCollaboratorRole }

// expireCollaboratorRole is ClearCollaboratorRole without the doer's assignment checks: the expiry of a grant is a
// system action (contract X12a 4.4, D-94). It is reachable only through services/slithub/internal/rolexpiry (X13-48),
// whose only caller is the expiry task of services/slithub/invite; doer is the run's doer (the cron doer or the
// administrator who ran the task) and is the audit actor.
func expireCollaboratorRole(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, upstream func(context.Context) error) (isCollab, removed bool, err error) {
	return clearRole(ctx, doer, repo, u, upstream, false)
}

func clearRole(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, upstream func(context.Context) error, checked bool) (isCollab, removed bool, err error) {
	s := RepoScope(repo)
	err = db.WithTx(ctx, func(ctx context.Context) error {
		var err error
		if isCollab, err = repo_model.IsCollaborator(ctx, repo.ID, u.ID); err != nil {
			return err
		}
		a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, u.ID)
		if err != nil || a == nil {
			return err
		}
		if checked {
			full, g, err := mayAssign(ctx, doer, s)
			if err != nil {
				return err
			}
			if err := checkCapPrev(ctx, full, g, roleString(a)); err != nil {
				return err
			}
		}
		if _, err := slithub_role_model.DeleteAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, u.ID); err != nil {
			return err
		}
		if upstream != nil {
			if err := upstream(ctx); err != nil {
				return err
			}
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, auditScope(ctx, s), assignFields(roleString(a), s, slithub_role_model.PrincipalUser, u.ID),
			assignFields("none", s, slithub_role_model.PrincipalUser, u.ID)); err != nil {
			return err
		}
		removed = true
		return nil
	})
	if err != nil {
		return isCollab, false, err
	}
	return isCollab, removed, nil
}

// CheckRemovable is the check of removing u's collaboration on repo (X13-25, A-138): mayAssign, then for a doer that
// is not full the cap on u's present role (the role row, else the collaboration mode), so a delegated holder below
// Owner cannot remove an Admin collaboration.
func CheckRemovable(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User) error {
	full, g, err := mayAssign(ctx, doer, RepoScope(repo))
	if err != nil || full {
		return err
	}
	cur, _, err := currentRepoUserRole(ctx, repo, u.ID)
	if err != nil {
		return err
	}
	return checkCapPrev(ctx, full, g, cur)
}

// RoleOnlyUser is a user holding a role on a repository without a collaboration row.
type RoleOnlyUser struct {
	User *user_model.User
	Role string // the assignment's role reference (key or role:<id>)
}

// RoleOnlyUsers lists the role-only assignees of repo (the collaborator page lists them after the collaborators).
func RoleOnlyUsers(ctx context.Context, repo *repo_model.Repository) ([]*RoleOnlyUser, error) {
	rows, err := slithub_role_model.ListAssignments(ctx, slithub_role_model.ScopeRepo, repo.ID)
	if err != nil {
		return nil, err
	}
	out := make([]*RoleOnlyUser, 0)
	for _, a := range rows {
		if a.PrincipalType != slithub_role_model.PrincipalUser {
			continue
		}
		if c, err := repo_model.IsCollaborator(ctx, repo.ID, a.PrincipalID); err != nil || c {
			continue
		}
		u, err := user_model.GetUserByID(ctx, a.PrincipalID)
		if err != nil {
			continue
		}
		out = append(out, &RoleOnlyUser{User: u, Role: roleString(a)})
	}
	return out, nil
}

// CollaboratorRoles maps user ID to the role reference of the role rows of repo (the dropdown shows it in place of
// the upstream mode).
func CollaboratorRoles(ctx context.Context, repo *repo_model.Repository) (map[int64]string, error) {
	rows, err := slithub_role_model.ListAssignments(ctx, slithub_role_model.ScopeRepo, repo.ID)
	if err != nil {
		return nil, err
	}
	m := make(map[int64]string, len(rows))
	for _, a := range rows {
		if a.PrincipalType == slithub_role_model.PrincipalUser {
			m[a.PrincipalID] = roleString(a)
		}
	}
	return m, nil
}

// MayManageDeployTokens: repository administrator, site administrator, or a role with manage_deploy_tokens on the
// repository; never an auditor (013 #2).
func MayManageDeployTokens(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (bool, error) {
	if doer == nil || doer.ID <= 0 || isAuditor(ctx, doer) {
		return false, nil
	}
	// may judges a barred instance owner as a non-administrator (BR-IAM-04-017).
	_, _, err := may(ctx, doer, RepoScope(repo), slithub_role_model.PermManageDeployTokens, errAssignRoles)
	if errors.Is(err, util.ErrPermissionDenied) {
		return false, nil
	}
	return err == nil, err
}

// PermissionRoleName is "maintain" when user holds that role row and the access mode is write, else "" (the permission
// answer then keeps the name of the access mode). // slithub: BR-MIG-04-015
func PermissionRoleName(ctx context.Context, repo *repo_model.Repository, userID int64, mode perm_model.AccessMode) (string, error) {
	if mode != perm_model.AccessModeWrite {
		return "", nil
	}
	roles, err := CollaboratorRoles(ctx, repo)
	if err != nil || roles[userID] != slithub_role_model.KeyMaintain {
		return "", err
	}
	return slithub_role_model.KeyMaintain, nil
}
