// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org

import (
	"context"
	"fmt"

	actions_model "gitea.dev/models/actions"
	activities_model "gitea.dev/models/activities"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	org_model "gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	secret_model "gitea.dev/models/secret"
	slithub_apps_model "gitea.dev/models/slithub/apps"   // slithub: BR-ORG-01-001
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken" // slithub: BR-IAM-05-020
	slithub_group_model "gitea.dev/models/slithub/group" // slithub: 0010
	slithub_role_model "gitea.dev/models/slithub/role"   // slithub: BR-IAM-04-001
	slithub_team_model "gitea.dev/models/slithub/team"   // slithub: BR-IAM-04-005
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_directory "gitea.dev/services/slithub/directory" // slithub: BR-IAM-03-002
)

// deleteOrganization deletes models associated to an organization.
func deleteOrganization(ctx context.Context, org *org_model.Organization) error {
	if org.Type != user_model.UserTypeOrganization {
		return fmt.Errorf("%s is a user not an organization", org.Name)
	}

	if err := db.DeleteBeans(ctx,
		&org_model.Team{OrgID: org.ID},
		&org_model.OrgUser{OrgID: org.ID},
		&org_model.TeamUser{OrgID: org.ID},
		&org_model.TeamUnit{OrgID: org.ID},
		&org_model.TeamInvite{OrgID: org.ID},
		&secret_model.Secret{OwnerID: org.ID},
		&user_model.Blocking{BlockerID: org.ID},
		&actions_model.ActionRunner{OwnerID: org.ID},
		&actions_model.ActionRunnerToken{OwnerID: org.ID},
		&actions_model.ActionScopedWorkflowSource{OwnerID: org.ID},
	); err != nil {
		return fmt.Errorf("DeleteBeans: %w", err)
	}
	if err := slithub_team_model.DeleteOrgRows(ctx, org.ID); err != nil { // slithub: BR-IAM-04-005
		return fmt.Errorf("DeleteOrgRows: %w", err) // slithub: BR-IAM-04-005
	} // slithub: BR-IAM-04-005
	if err := slithub_role_model.DeleteTargetRows(ctx, "org", org.ID); err != nil { // slithub: BR-IAM-04-001
		return fmt.Errorf("DeleteTargetRows: %w", err) // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	if _, err := slithub_apps_model.DeleteOwnerRows(ctx, org.ID); err != nil { // slithub: BR-ORG-01-001
		return fmt.Errorf("DeleteOwnerRows: %w", err) // slithub: BR-ORG-01-001
	} // slithub: BR-ORG-01-001
	if err := slithub_deploytoken_model.DeleteOwnerRows(ctx, org.ID); err != nil { // slithub: BR-IAM-05-020
		return fmt.Errorf("DeleteOwnerRows: %w", err) // slithub: BR-IAM-05-020
	} // slithub: BR-IAM-05-020

	if _, err := db.GetEngine(ctx).ID(org.ID).Delete(new(user_model.User)); err != nil {
		return fmt.Errorf("Delete: %w", err)
	}

	return nil
}

// DeleteOrganization completely and permanently deletes everything of organization.
func DeleteOrganization(ctx context.Context, org *org_model.Organization, purge bool) error {
	if err := slithub_apps_model.RefuseOwnerWithApps(ctx, org.ID, org.Name); err != nil { // slithub: BR-ORG-01-001
		return err // slithub: BR-ORG-01-001
	} // slithub: BR-ORG-01-001
	// outside the transaction below, because each repository deletion owns one and deletes storage after committing
	if purge {
		if err := repo_service.DeleteOwnerRepositoriesDirectly(ctx, org.AsUser()); err != nil {
			return err
		}
	}

	if err := db.WithTx(ctx, func(ctx context.Context) error {
		// Check ownership of repository.
		count, err := repo_model.CountRepositories(ctx, repo_model.CountRepositoryOptions{OwnerID: org.ID})
		if err != nil {
			return fmt.Errorf("GetRepositoryCount: %w", err)
		} else if count > 0 {
			return repo_model.ErrUserOwnRepos{UID: org.ID}
		}

		// Check ownership of packages.
		if ownsPackages, err := packages_model.HasOwnerPackages(ctx, org.ID); err != nil {
			return fmt.Errorf("HasOwnerPackages: %w", err)
		} else if ownsPackages {
			return packages_model.ErrUserOwnPackages{UID: org.ID}
		}
		if err := slithub_group_model.DeleteNode(ctx, org.ID); err != nil { // slithub: 0010
			return err // slithub: 0010
		} // slithub: 0010
		if err := slithub_directory.DeactivateOrgSAMLSources(ctx, org.ID); err != nil { // slithub: BR-IAM-03-002
			return err // slithub: BR-IAM-03-002
		} // slithub: BR-IAM-03-002

		if err := deleteOrganization(ctx, org); err != nil {
			return fmt.Errorf("DeleteOrganization: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	audit.Record(ctx, audit_model.OrganizationDelete, org.AsUser())
	slithub_group_model.Reload(ctx) // slithub: 0010

	// FIXME: system notice
	// Note: There are something just cannot be roll back,
	//	so just keep error logs of those operations.
	path := gitrepo.UserLocalPath(org.Name)

	if err := util.RemoveAllWithRetry(path); err != nil {
		return fmt.Errorf("failed to RemoveAll %s: %w", path, err)
	}

	if len(org.Avatar) > 0 {
		avatarPath := org.CustomAvatarRelativePath()
		if err := storage.Avatars.Delete(avatarPath); err != nil {
			return fmt.Errorf("failed to remove %s: %w", avatarPath, err)
		}
	}

	return nil
}

func updateRepoForVisibilityChanged(ctx context.Context, repo *repo_model.Repository, makePrivate bool) error {
	if err := repo.LoadOwner(ctx); err != nil {
		return fmt.Errorf("LoadOwner: %w", err)
	}

	// Organization repository need to recalculate access table when visibility is changed.
	if err := access_model.RecalculateAccesses(ctx, repo); err != nil {
		return fmt.Errorf("RecalculateAccesses: %w", err)
	}

	if makePrivate {
		if _, err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Cols("is_private").Update(&activities_model.Action{
			IsPrivate: true,
		}); err != nil {
			return err
		}

		// the repo is no longer publicly visible, so drop stars and watches from users who can no longer
		// see it, matching the direct repository-private transition (see services/repository)
		if err := repo_model.ClearRepoStars(ctx, repo.ID); err != nil {
			return err
		}
		if err := repo_model.ClearRepoWatches(ctx, repo.ID); err != nil {
			return err
		}
	}

	// Create/Remove git-daemon-export-ok for git-daemon...
	if err := repo_service.CheckDaemonExportOK(ctx, repo); err != nil {
		return err
	}

	// If visibility is changed, we need to update the issue indexer.
	// Since the data in the issue indexer have field to indicate if the repo is public or not.
	// FIXME: it should check organization visibility instead of repository visibility only.
	issue_indexer.UpdateRepoIndexer(ctx, repo.ID)

	forkRepos, err := repo_model.GetRepositoriesByForkID(ctx, repo.ID)
	if err != nil {
		return fmt.Errorf("getRepositoriesByForkID: %w", err)
	}
	for i := range forkRepos {
		if err := updateRepoForVisibilityChanged(ctx, forkRepos[i], makePrivate); err != nil {
			return fmt.Errorf("updateRepoForVisibilityChanged[%s]: %w", forkRepos[i].FullName(), err)
		}
	}
	return nil
}

func ChangeOrganizationVisibility(ctx context.Context, org *org_model.Organization, visibility structs.VisibleType) error {
	if org.Visibility == visibility {
		return nil
	}

	oldVisibility := org.Visibility
	org.Visibility = visibility
	// FIXME: If it's a big forks network(forks and sub forks), the database transaction will be too long to fail.
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_model.UpdateUserColsNoAutoTime(ctx, org.AsUser(), "visibility"); err != nil {
			return err
		}

		repos, _, err := repo_model.GetUserRepositories(ctx, repo_model.SearchRepoOptions{
			Actor: org.AsUser(), Private: true, ListOptions: db.ListOptionsAll,
		})
		if err != nil {
			return err
		}
		for _, repo := range repos {
			if err := updateRepoForVisibilityChanged(ctx, repo, visibility == structs.VisibleTypePrivate); err != nil {
				return fmt.Errorf("updateRepoForVisibilityChanged: %w", err)
			}
		}
		return repo_service.EnforceOwnerForks(ctx, org.ID) // slithub: BR-CR-08-005: forks of the organisation's repositories never expose more than their source
	}); err != nil {
		return err
	}

	audit.Record(ctx, audit_model.OrganizationVisibility, org.AsUser(),
		"old_visibility", oldVisibility.String(), "new_visibility", visibility.String())

	return nil
}

// UpdateOrgEmailAddress validates and updates the organization's contact email.
// A nil email means no change.
func UpdateOrgEmailAddress(ctx context.Context, org *org_model.Organization, email *string) error {
	if email == nil {
		return nil
	}

	if *email != "" {
		if err := user_model.ValidateEmail(*email); err != nil {
			return err
		}
	}

	org.Email = *email
	return user_model.UpdateUserCols(ctx, org.AsUser(), "email")
}
