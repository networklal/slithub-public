// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package token

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	slithub_setting "gitea.dev/services/slithub/setting"
	user_service "gitea.dev/services/user"
)

// CreateServiceAccountOptions is a creation request: Org is an organisation name (level org), Repo "owner/name".
type CreateServiceAccountOptions struct {
	Name, Level, Org, Repo string
}

// Manages reports whether doer owns the organisation of the organisation-level service account accountID
// (contract S15 D1); false for no row and for the instance and repository levels.
func Manages(ctx context.Context, doer *user_model.User, accountID int64) (bool, error) {
	if doer == nil {
		return false, nil
	}
	row, err := serviceaccount.Get(ctx, accountID)
	if err != nil || row == nil || row.Level != serviceaccount.LevelOrg {
		return false, err
	}
	return organization.IsOrganizationOwner(ctx, row.OrgID, doer.ID)
}

func levelError(msg string) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, "level: rule enum: %s", msg)
}

// target resolves the level and its organisation or repository into a row (without user and creator).
func target(ctx context.Context, opts CreateServiceAccountOptions) (*serviceaccount.ServiceAccount, *user_model.User, error) {
	row := &serviceaccount.ServiceAccount{Level: opts.Level}
	switch opts.Level {
	case serviceaccount.LevelInstance:
		if opts.Org != "" || opts.Repo != "" {
			return nil, nil, levelError("an instance account takes neither org nor repo")
		}
		return row, nil, nil
	case serviceaccount.LevelOrg:
		if opts.Org == "" || opts.Repo != "" {
			return nil, nil, levelError("an organisation account takes org and no repo")
		}
		org, err := user_model.GetUserByName(ctx, opts.Org)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				return nil, nil, util.ErrorWrap(util.ErrUnprocessableContent, "org: rule exists: organisation %s not found", opts.Org)
			}
			return nil, nil, err
		}
		if !org.IsOrganization() {
			return nil, nil, util.ErrorWrap(util.ErrUnprocessableContent, "org: rule exists: %s is not an organisation", opts.Org)
		}
		row.OrgID = org.ID
		return row, org, nil
	case serviceaccount.LevelRepo:
		owner, name, ok := strings.Cut(opts.Repo, "/")
		if opts.Org != "" || !ok {
			return nil, nil, levelError("a repository account takes repo as owner/name and no org")
		}
		repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, owner, name)
		if err != nil {
			if repo_model.IsErrRepoNotExist(err) {
				return nil, nil, util.ErrorWrap(util.ErrUnprocessableContent, "repo: rule exists: repository %s not found", opts.Repo)
			}
			return nil, nil, err
		}
		if err := repo.LoadOwner(ctx); err != nil {
			return nil, nil, err
		}
		row.RepoID = repo.ID
		if repo.Owner.IsOrganization() {
			row.OrgID = repo.OwnerID
		}
		return row, nil, nil
	}
	return nil, nil, levelError("level must be instance, org or repo")
}

// CreateServiceAccount creates a bot user with a slithub_service_account row (BR-IAM-05-029 #1, #4): an administrator
// any level; an organisation owner only level org of a top-level organisation while service_account.owner_create is on.
func CreateServiceAccount(ctx context.Context, doer *user_model.User, opts CreateServiceAccountOptions) (*user_model.User, error) {
	if doer == nil {
		return nil, util.ErrPermissionDenied
	}
	row, org, err := target(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !doer.IsAdmin {
		if org == nil {
			return nil, util.ErrPermissionDenied
		}
		owner, err := organization.IsOrganizationOwner(ctx, org.ID, doer.ID)
		if err != nil {
			return nil, err
		}
		if !owner {
			return nil, util.ErrPermissionDenied
		}
		if len(grouptree.Ancestors(org.ID)) > 0 {
			return nil, util.ErrorWrap(util.ErrPermissionDenied, "org: rule top_level: only owners of a top-level organisation may create service accounts")
		}
		if !registry.Bool(registry.KeyServiceAccountOwnerCreate, slithub_setting.ScopeOfOrg(org)) {
			return nil, util.ErrorWrap(util.ErrPermissionDenied, "service_account.owner_create: rule disabled: organisation owners may not create service accounts")
		}
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*user_model.User, error) {
		sa := &user_model.User{Name: opts.Name, Email: opts.Name + "@" + setting.Service.NoReplyAddress, Type: user_model.UserTypeBot, IsActive: true}
		if err := user_model.AdminCreateUser(ctx, sa, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(true)}); err != nil {
			return nil, err
		}
		row.UserID = sa.ID
		row.CreatedBy = doer.ID
		row.CreatedUnix = timeutil.TimeStampNow()
		if err := serviceaccount.Insert(ctx, row); err != nil {
			return nil, err
		}
		return sa, slithub_audit.RecordTxWith(ctx, doer, ActionServiceAccountCreate, audit.ScopeFromUser(sa), nil,
			map[string]any{"user_id": sa.ID, "name": sa.Name, "level": row.Level, "org_id": row.OrgID, "repo_id": row.RepoID},
			map[string]any{"account": sa.Name})
	})
}

// GetServiceAccount loads the service account name; a user without a row is not found. orgID > 0 also requires an
// organisation-level account of that organisation.
func GetServiceAccount(ctx context.Context, name string, orgID int64) (*user_model.User, *serviceaccount.ServiceAccount, error) {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return nil, nil, util.NewNotExistErrorf("service account not found")
		}
		return nil, nil, err
	}
	row, err := serviceaccount.Get(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	if row == nil || (orgID > 0 && (row.Level != serviceaccount.LevelOrg || row.OrgID != orgID)) {
		return nil, nil, util.NewNotExistErrorf("service account not found")
	}
	return u, row, nil
}

// RenameServiceAccount renames a service account (administrators only).
func RenameServiceAccount(ctx context.Context, doer, sa *user_model.User, newName string) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	oldName := sa.Name
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_service.RenameUser(ctx, sa, newName, doer); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionServiceAccountRename, audit.ScopeFromUser(sa),
			map[string]any{"user_id": sa.ID, "name": oldName}, map[string]any{"user_id": sa.ID, "name": newName},
			map[string]any{"account": newName})
	})
}

// DeleteServiceAccount deletes a service account through the C2 delete (administrators only); removeContributions
// also deletes the issues it opened. The event is recorded in its own transaction after the delete (A-81).
func DeleteServiceAccount(ctx context.Context, doer, sa *user_model.User, removeContributions bool) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	scope := audit.ScopeFromUser(sa)
	if err := slithub_erasure.SubmitDelete(ctx, doer, sa, removeContributions); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, ActionServiceAccountDelete, scope,
			map[string]any{"user_id": sa.ID, "name": sa.Name, "remove_contributions": removeContributions}, nil,
			map[string]any{"account": sa.Name})
	})
}

// ListServiceAccounts lists the service accounts of an organisation (orgID > 0) or all of them (administrators).
func ListServiceAccounts(ctx context.Context, doer *user_model.User, orgID int64, opts db.ListOptions) ([]*api.SlithubServiceAccount, int64, error) {
	if doer == nil || (orgID == 0 && !doer.IsAdmin) {
		return nil, 0, util.ErrPermissionDenied
	}
	if orgID > 0 && !doer.IsAdmin {
		owner, err := organization.IsOrganizationOwner(ctx, orgID, doer.ID)
		if err != nil {
			return nil, 0, err
		}
		if !owner {
			return nil, 0, util.ErrPermissionDenied
		}
	}
	rows, n, err := serviceaccount.List(ctx, orgID, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*api.SlithubServiceAccount, 0, len(rows))
	for _, r := range rows {
		u, err := user_model.GetUserByID(ctx, r.UserID)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				continue
			}
			return nil, 0, err
		}
		out = append(out, &api.SlithubServiceAccount{
			ID: u.ID, Login: u.Name, Level: r.Level, OrgID: r.OrgID, RepoID: r.RepoID, Created: r.CreatedUnix.AsTime().UTC(),
		})
	}
	return out, n, nil
}
