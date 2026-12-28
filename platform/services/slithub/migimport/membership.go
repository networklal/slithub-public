// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migimport // slithub: BR-MIG-04-015

import (
	"context"
	"errors"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
	slithub_role "gitea.dev/services/slithub/role"
)

func init() { slithub_placeholder.OnCompleted = ApplyHeld }

var setCollaboratorRole = slithub_role.SetCollaboratorRole // a variable for the tests

var errLostTransaction = errors.New("the membership could not be applied and the transaction was closed")

// MapRole maps a source role to the Platform role, never above maintain; "" gives nothing (MB-15).
func MapRole(source string) string {
	switch source {
	case "owner", "admin":
		return slithub_role_model.KeyMaintain
	case "write", "read":
		return source
	}
	return ""
}

var roleRank = map[string]int{"read": 1, "write": 2, slithub_role_model.KeyMaintain: 3}

func modeRank(mode perm_model.AccessMode) int {
	switch {
	case mode >= perm_model.AccessModeAdmin:
		return 4
	case mode == perm_model.AccessModeWrite:
		return 2
	case mode == perm_model.AccessModeRead:
		return 1
	}
	return 0
}

// ApplyMembership gives target the mapped role on repo when it is above the current one, as doer, who must administer
// the repository. A refusal is logged and returns nil: it never stops an import or an acceptance.
func ApplyMembership(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, target *user_model.User, role string) error {
	rank := roleRank[role]
	if rank == 0 {
		return nil
	}
	skip := func(reason string) error {
		log.Info("imported membership not applied: repository %d, user %d, role %s: %s", repo.ID, target.ID, role, reason)
		return nil
	}
	inTx := db.InTransaction(ctx)
	ctx = audit.WithDoer(ctx, doer)

	doerPerm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !doerPerm.IsAdmin() {
		return skip("the doer does not administer the repository")
	}
	if target.IsOrganization() || !target.IsActive || slithub_role_model.IsAuditor(ctx, target) {
		return skip("the account cannot take a role")
	}
	if err := serviceaccount.MayJoin(ctx, target.ID, repo.OwnerID, repo.ID); errors.Is(err, util.ErrPermissionDenied) {
		return skip(err.Error())
	} else if err != nil {
		return err
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	if user_model.IsUserBlockedBy(ctx, target, repo.OwnerID) || user_model.IsUserBlockedBy(ctx, repo.Owner, target.ID) {
		return skip("blocked")
	}
	roles, err := slithub_role.CollaboratorRoles(ctx, repo)
	if err != nil {
		return err
	}
	if _, set := roles[target.ID]; set { // a role somebody set on purpose is never replaced
		return skip("the user holds a role")
	}
	cur, err := access_model.GetIndividualUserRepoPermission(ctx, repo, target)
	if err != nil {
		return err
	}
	// the effective access is lower than the stored mode while the organisation's two-factor rule blocks the user
	stored := perm_model.AccessModeNone
	if c, err := repo_model.GetCollaboration(ctx, repo.ID, target.ID); err != nil {
		return err
	} else if c != nil {
		stored = c.Mode
	}
	if rank <= modeRank(max(stored, cur.AccessMode, cur.UnitAccessMode(unit.TypeCode))) {
		return nil
	}

	if role == slithub_role_model.KeyMaintain {
		err = setCollaboratorRole(ctx, doer, repo, target, role, 0)
	} else {
		err = repo_service.AddOrUpdateCollaborator(ctx, repo, target, perm_model.ParseAccessMode(role))
	}
	// db.WithTx closes the outer transaction when an inner one fails: "log and continue" would keep half of it
	if inTx && !db.InTransaction(ctx) {
		return errors.Join(errLostTransaction, err)
	}
	if errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrInvalidArgument) || errors.Is(err, util.ErrUnprocessableContent) ||
		errors.Is(err, user_model.ErrBlockedUser) || errors.Is(err, perm_model.ErrInvalidAccessMode) {
		return skip(err.Error())
	}
	return err
}

// ApplyHeld applies the memberships held on a placeholder to the user who accepted it, as the requester (MB-17).
func ApplyHeld(ctx context.Context, placeholderID, targetID, requestedBy int64) error {
	doer, err := user_model.GetUserByID(ctx, requestedBy)
	if user_model.IsErrUserNotExist(err) {
		log.Info("imported memberships of placeholder %d not applied: the requester %d is gone", placeholderID, requestedBy)
		return nil
	} else if err != nil {
		return err
	}
	target, err := user_model.GetUserByID(ctx, targetID)
	if err != nil {
		return err
	}
	var rows []*slithub_placeholder_model.Membership
	if err := db.GetEngine(ctx).Where("placeholder_id = ?", placeholderID).Asc("id").Find(&rows); err != nil {
		return err
	}
	for _, row := range rows {
		repo, err := repo_model.GetRepositoryByID(ctx, row.RepoID)
		if repo_model.IsErrRepoNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := ApplyMembership(ctx, doer, repo, target, MapRole(perm_model.AccessMode(row.AccessMode).ToString())); err != nil {
			return err
		}
	}
	return nil
}
