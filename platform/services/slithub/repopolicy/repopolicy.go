// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repopolicy holds the organisation policies on repository visibility changes, deletion and transfer, and the
// soft delete that makes a deletion restorable (contract S18, BR-ORG-03-004, BR-ORG-03-005). services/repository
// imports it, so it never imports services/repository.
package repopolicy

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

type purgeKey struct{}

// WithPurge marks a purge: SoftDelete then lets upstream delete the repository.
func WithPurge(ctx context.Context) context.Context {
	return context.WithValue(ctx, purgeKey{}, true)
}

func isPurge(ctx context.Context) bool {
	v, _ := ctx.Value(purgeKey{}).(bool)
	return v
}

// ownerPath is the full group path of the owner, else its name.
func ownerPath(owner *user_model.User) string {
	if p, ok := grouptree.PathOf(owner.ID); ok {
		return p
	}
	return owner.Name
}

// IsRepoOwner: for an organisation or group, an owner of it or an ancestor or a site administrator (F5 D8); for a
// user-owned repository, that user or a site administrator.
func IsRepoOwner(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return false, err
	}
	if !repo.Owner.IsOrganization() {
		return doer.ID == repo.OwnerID || doer.IsAdmin, nil
	}
	return grouprole.IsOwnerActing(ctx, doer, repo.OwnerID) // slithub: BR-GOV-02-008
}

// orgPolicy returns the effective value of key for an organisation-owned repository, "" for a user-owned one.
func orgPolicy(ctx context.Context, repo *repo_model.Repository, key string) (string, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return "", err
	}
	if !repo.Owner.IsOrganization() {
		return "", nil
	}
	return registry.String(key, slithub_setting.ScopeOfOrg(repo.Owner)), nil
}

// CheckVisibility refuses a visibility change by a non-owner while repos.visibility_change is owners (004 #1).
func CheckVisibility(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	v, err := orgPolicy(ctx, repo, registry.KeyReposVisibilityChange)
	if err != nil || v != registry.ReposOwners {
		return err
	}
	if ok, err := IsRepoOwner(ctx, doer, repo); err != nil || ok {
		return err
	}
	return util.NewPermissionDeniedErrorf("visibility: rule repos.visibility_change: only owners of %s may change the visibility of its repositories", ownerPath(repo.Owner))
}

// CheckDeleteTransfer refuses a deletion or transfer (verb "delete" or "transfer") by a non-owner while
// repos.delete_transfer is owners (005 #1, #2).
func CheckDeleteTransfer(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, verb string) error {
	v, err := orgPolicy(ctx, repo, registry.KeyReposDeleteTransfer)
	if err != nil || v != registry.ReposOwners {
		return err
	}
	if ok, err := IsRepoOwner(ctx, doer, repo); err != nil || ok {
		return err
	}
	return util.NewPermissionDeniedErrorf("repository: rule repos.delete_transfer: only owners and administrators may %s repositories of %s", verb, ownerPath(repo.Owner))
}

// CheckGroupDeletion refuses (409) deleting a group whose subtree still owns a repository while repos.delete_transfer
// is not owners at the group's scope (005 rule 2).
func CheckGroupDeletion(ctx context.Context, org *organization.Organization) error {
	ids := []int64{org.ID}
	for i := 0; i < len(ids); i++ {
		for _, c := range grouptree.Children(ids[i]) {
			ids = append(ids, c.OrgID)
		}
	}
	n, err := db.GetEngine(ctx).Table("repository").In("owner_id", ids).Count()
	if err != nil || n == 0 {
		return err
	}
	if registry.String(registry.KeyReposDeleteTransfer, slithub_setting.ScopeOfOrg(org.AsUser())) == registry.ReposOwners {
		return nil
	}
	return util.NewAlreadyExistErrorf("group: rule repos.delete_transfer: %s still holds repositories; set repos.delete_transfer to owners before deleting it", ownerPath(org.AsUser()))
}
