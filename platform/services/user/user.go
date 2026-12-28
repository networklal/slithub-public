// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"   // slithub: NFR-020
	slithub_group_model "gitea.dev/models/slithub/group"       // slithub: 0010
	slithub_identity_model "gitea.dev/models/slithub/identity" // slithub: BR-ADMIN-01-021
	slithub_snippet_model "gitea.dev/models/slithub/snippet"   // slithub: BR-COLLAB-03-023
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_grouptree "gitea.dev/modules/slithub/grouptree" // slithub: 0010
	"gitea.dev/modules/storage"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/agit"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/packages"
	container_service "gitea.dev/services/packages/container"
	repo_service "gitea.dev/services/repository"
	slithub_group "gitea.dev/services/slithub/group"           // slithub: 0010
	slithub_userrename "gitea.dev/services/slithub/userrename" // slithub: BR-IAM-03-015
	websocket_service "gitea.dev/services/websocket"

	slithub_scim_model "gitea.dev/models/slithub/scim"       // slithub: BR-IAM-03-017
	slithub_adminflag "gitea.dev/services/slithub/adminflag" // slithub: BR-ORG-02-001
)

// deleteOwnerRepos is the first step after the disabling commit of a purge. // slithub: BR-ORG-02-001
var deleteOwnerRepos = repo_service.DeleteOwnerRepositoriesDirectly // slithub: BR-ORG-02-001 swapped by tests
var deleteSnippetsByOwner = slithub_snippet_model.DeleteByOwner     // slithub: BR-COLLAB-03-023 swapped by tests

// CheckRename runs the checks of RenameUser without writing anything. // slithub: BR-ORG-02-001
func CheckRename(ctx context.Context, u *user_model.User, newUserName string, doer *user_model.User) error { // slithub: BR-ORG-02-001
	if newUserName == u.Name {
		return nil
	}
	if slithub_grouptree.IsSubgroup(u.ID) { // slithub: 0010
		return util.NewInvalidArgumentErrorf("a subgroup is renamed by moving it") // slithub: 0010
	} // slithub: 0010

	// Non-local users are not allowed to change their own username, but admins are
	isExternalUser := !u.IsOrganization() && !u.IsLocal()
	if isExternalUser && !doer.IsAdmin {
		return user_model.ErrUserIsNotLocal{UID: u.ID, Name: u.Name}
	}

	if err := user_model.IsUsableUsername(newUserName); err != nil && !slithub_grouptree.InternalRenameAllowed(ctx, u.ID, newUserName) { // slithub: BR-ORG-01-034
		return err
	}

	if strings.EqualFold(newUserName, u.Name) { // slithub: BR-ORG-02-001
		return nil // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	if isExist, err := user_model.IsUserExist(ctx, u.ID, newUserName); err != nil { // slithub: BR-ORG-02-001
		return err // slithub: BR-ORG-02-001
	} else if isExist { // slithub: BR-ORG-02-001
		return user_model.ErrUserAlreadyExist{Name: newUserName} // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	return nil // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

// RenameUser renames a user // slithub: BR-ORG-02-001
func RenameUser(ctx context.Context, u *user_model.User, newUserName string, doer *user_model.User) error { // slithub: BR-ORG-02-001
	if err := CheckRename(ctx, u, newUserName, doer); err != nil || newUserName == u.Name { // slithub: BR-ORG-02-001
		return err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001

	onlyCapitalization := strings.EqualFold(newUserName, u.Name)
	oldUserName := u.Name

	if onlyCapitalization {
		u.Name = newUserName
		if err := user_model.UpdateUserCols(ctx, u, "name"); err != nil {
			u.Name = oldUserName
			return err
		}
		if err := repo_model.UpdateRepositoryOwnerNames(ctx, u.ID, newUserName); err != nil {
			return err
		}

		recordNameChange(ctx, u, oldUserName)

		return nil
	}

	ctx, committer, err := db.TxContext(ctx)
	if err != nil {
		return err
	}
	defer committer.Close()

	isExist, err := user_model.IsUserExist(ctx, u.ID, newUserName)
	if err != nil {
		return err
	}
	if isExist {
		return user_model.ErrUserAlreadyExist{
			Name: newUserName,
		}
	}
	if err := slithub_group.ClaimOwnerName(ctx, newUserName); err != nil { // slithub: 0010: the tree version row before any repository or account row (X17c, A-311)
		return err // slithub: 0010
	} // slithub: 0010

	if err = repo_model.UpdateRepositoryOwnerName(ctx, oldUserName, newUserName); err != nil {
		return err
	}

	if err = user_model.NewUserRedirect(ctx, u.ID, oldUserName, newUserName); err != nil {
		return err
	}

	if err := agit.UserNameChanged(ctx, u, newUserName); err != nil {
		return err
	}
	if err := container_service.UpdateRepositoryNames(ctx, u, newUserName); err != nil {
		return err
	}

	u.Name = newUserName
	u.LowerName = strings.ToLower(newUserName)
	if err := user_model.UpdateUserCols(ctx, u, "name", "lower_name"); err != nil {
		u.Name = oldUserName
		u.LowerName = strings.ToLower(oldUserName)
		return err
	}
	if slithub_userrename.RowsOnly(ctx, u.ID, oldUserName, newUserName) { // slithub: BR-IAM-03-015
		return committer.Commit() // slithub: BR-IAM-03-015
	} // slithub: BR-IAM-03-015

	// Do not fail if directory does not exist
	if err = util.RenameWithRetry(gitrepo.UserLocalPath(oldUserName), gitrepo.UserLocalPath(newUserName)); err != nil && !os.IsNotExist(err) {
		u.Name = oldUserName
		u.LowerName = strings.ToLower(oldUserName)
		return fmt.Errorf("rename user directory: %w", err)
	}

	if err = committer.Commit(); err != nil {
		u.Name = oldUserName
		u.LowerName = strings.ToLower(oldUserName)
		if err2 := util.RenameWithRetry(gitrepo.UserLocalPath(newUserName), gitrepo.UserLocalPath(oldUserName)); err2 != nil && !os.IsNotExist(err2) {
			log.Error("Unable to rollback directory change during failed username change from: %s to: %s. DB Error: %v. Filesystem Error: %v", oldUserName, newUserName, err, err2)
			return fmt.Errorf("failed to rollback directory change during failed username change from: %s to: %s. DB Error: %w. Filesystem Error: %v", oldUserName, newUserName, err, err2)
		}
		return err
	}

	recordNameChange(ctx, u, oldUserName)
	slithub_group_model.Reload(ctx) // slithub: 0010

	return nil
}

func recordNameChange(ctx context.Context, u *user_model.User, oldUserName string) {
	if u.IsOrganization() {
		audit.Record(ctx, audit_model.OrganizationName, u, "previous_name", oldUserName)
	} else {
		audit.Record(ctx, audit_model.UserName, u, "previous_name", oldUserName)
	}
}

// DeleteUser completely and permanently deletes everything of a user,
// but issues/comments/pulls will be kept and shown as someone has been deleted,
// unless the user is younger than USER_DELETE_WITH_COMMENTS_MAX_DAYS.
func DeleteUser(ctx context.Context, u *user_model.User, purge bool) error {
	if u.IsOrganization() {
		return fmt.Errorf("%s is an organization not a user", u.Name)
	}

	if purge {
		parent := ctx                               // slithub: BR-ORG-02-001
		ctx, committer, err := db.TxContext(parent) // slithub: BR-ORG-02-001
		if err != nil {                             // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		defer committer.Close()                         // slithub: BR-ORG-02-001
		if err := refuseLastAdmin(ctx, u); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := slithub_group.RefuseLastOwnerApps(ctx, u); err != nil { // slithub: BR-IAM-06-013
			return err // slithub: BR-IAM-06-013
		} // slithub: BR-IAM-06-013
		before, hadPassword, err := slithub_adminflag.PurgeState(ctx, u.ID) // slithub: BR-ORG-02-001
		if err != nil {                                                     // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		// Disable the user first
		// NOTE: This is deliberately not within a transaction as it must disable the user immediately to prevent any further action by the user to be purged.
		// slithub: the short transaction commits at once; it ties the write to the last-administrator guard. // slithub: BR-ORG-02-001
		if err := slithub_erasure_model.HoldPurge(ctx, u.ID); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := user_model.UpdateUserCols(ctx, &user_model.User{
			ID:              u.ID,
			IsActive:        false,
			IsRestricted:    true,
			IsAdmin:         false,
			ProhibitLogin:   true,
			Passwd:          "",
			Salt:            "",
			PasswdHashAlgo:  "",
			MaxRepoCreation: 0,
		}, "is_active", "is_restricted", "is_admin", "prohibit_login", "max_repo_creation", "passwd", "salt", "passwd_hash_algo"); err != nil {
			return fmt.Errorf("unable to disable user: %s[%d] prior to purge. UpdateUserCols: %w", u.Name, u.ID, err)
		}
		after, _, err := slithub_adminflag.PurgeState(ctx, u.ID) // slithub: BR-ORG-02-001
		if err != nil {                                          // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := slithub_adminflag.RecordPurge(ctx, u, before, after, hadPassword); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := committer.Commit(); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		ctx = parent // slithub: BR-ORG-02-001

		// Force any logged in sessions to log out
		// FIXME: We also need to tell the session manager to log them out too.
		websocket_service.PublishLogout(u.ID, "")

		// Delete all repos belonging to this user
		// Now this is not within a transaction because there are internal transactions within the DeleteRepository
		// BUT: the db will still be consistent even if a number of repos have already been deleted.
		// And in fact we want to capture any repositories that are being created in other transactions in the meantime
		//
		// An alternative option here would be write a DeleteAllRepositoriesForUserID function which would delete all of the repos
		// but such a function would likely get out of date
		err = deleteOwnerRepos(ctx, u) // slithub: BR-ORG-02-001
		if err != nil {
			return err
		}

		// Remove from Organizations and delete last owner organizations
		// Now this is not within a transaction because there are internal transactions within the DeleteOrganization
		// BUT: the db will still be consistent even if a number of organizations memberships and organizations have already been deleted
		// And in fact we want to capture any organization additions that are being created in other transactions in the meantime
		//
		// An alternative option here would be write a function which would delete all organizations but it seems
		// but such a function would likely get out of date
		for {
			orgs, err := db.Find[organization.Organization](ctx, organization.FindOrgOptions{
				ListOptions: db.ListOptions{
					PageSize: repo_model.RepositoryListDefaultPageSize,
					Page:     1,
				},
				UserID:            u.ID,
				IncludeVisibility: structs.VisibleTypePrivate,
			})
			if err != nil {
				return fmt.Errorf("unable to find org list for %s[%d]. Error: %w", u.Name, u.ID, err)
			}
			if len(orgs) == 0 {
				break
			}
			for _, org := range orgs {
				if err := org_service.RemoveOrgUser(ctx, org, u); err != nil {
					if organization.IsErrLastOrgOwner(err) {
						err = org_service.DeleteOrganization(ctx, org, true)
						if err != nil {
							return fmt.Errorf("unable to delete organization %d: %w", org.ID, err)
						}
					}
					if err != nil {
						return fmt.Errorf("unable to remove user %s[%d] from org %s[%d]. Error: %w", u.Name, u.ID, org.Name, org.ID, err)
					}
				}
			}
		}

		// Delete Packages
		if setting.Packages.Enabled {
			if _, err := packages.RemoveAllPackages(ctx, u.ID); err != nil {
				return err
			}
		}
	}

	var snippetIDs []int64 // slithub: BR-COLLAB-03-023
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := refuseLastAdmin(ctx, u); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		// Note: A user owns any repository or belongs to any organization
		//	cannot perform delete operation. This causes a race with the purge above
		//  however consistency requires that we ensure that this is the case

		// Check ownership of repository.
		count, err := repo_model.CountRepositories(ctx, repo_model.CountRepositoryOptions{OwnerID: u.ID})
		if err != nil {
			return fmt.Errorf("GetRepositoryCount: %w", err)
		} else if count > 0 {
			return repo_model.ErrUserOwnRepos{UID: u.ID}
		}

		// Check membership of organization.
		count, err = organization.GetOrganizationCount(ctx, u)
		if err != nil {
			return fmt.Errorf("GetOrganizationCount: %w", err)
		} else if count > 0 {
			return organization.ErrUserHasOrgs{UID: u.ID}
		}

		// Check ownership of packages.
		if ownsPackages, err := packages_model.HasOwnerPackages(ctx, u.ID); err != nil {
			return fmt.Errorf("HasOwnerPackages: %w", err)
		} else if ownsPackages {
			return packages_model.ErrUserOwnPackages{UID: u.ID}
		}

		if err := slithub_identity_model.RememberDeletedBot(ctx, u); err != nil { // slithub: BR-ADMIN-01-021
			return err // slithub: BR-ADMIN-01-021
		} // slithub: BR-ADMIN-01-021
		if err := slithub_erasure_model.OnUserDelete(ctx, u.ID); err != nil { // slithub: NFR-020
			return err // slithub: NFR-020
		} // slithub: NFR-020
		if snippetIDs, err = deleteSnippetsByOwner(ctx, u.ID); err != nil { // slithub: BR-COLLAB-03-023
			return err // slithub: BR-COLLAB-03-023
		} // slithub: BR-COLLAB-03-023
		if err := deleteUser(ctx, u, purge); err != nil {
			return fmt.Errorf("DeleteUser: %w", err)
		}

		// Finally delete any unlinked attachments, this will also delete the attached files
		if err := deleteUserUnlinkedAttachments(ctx, u); err != nil {
			return fmt.Errorf("deleteUserUnlinkedAttachments: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	slithub_snippet_model.RemoveRepos(ctx, snippetIDs) // slithub: BR-COLLAB-03-023
	if err := asymkey_service.RewriteAllPublicKeys(ctx); err != nil {
		return err
	}
	if err := asymkey_service.RewriteAllPrincipalKeys(ctx); err != nil {
		return err
	}

	// Note: There are something just cannot be roll back, so just keep error logs of those operations.
	path := gitrepo.UserLocalPath(u.Name)
	if err := util.RemoveAllWithRetry(path); err != nil {
		err = fmt.Errorf("failed to RemoveAll %s: %w", path, err)
		_ = system_model.CreateNotice(ctx, system_model.NoticeTask, fmt.Sprintf("delete user '%s': %v", u.Name, err))
	}

	if u.Avatar != "" {
		avatarPath := u.CustomAvatarRelativePath()
		if err := storage.Avatars.Delete(avatarPath); err != nil {
			err = fmt.Errorf("failed to remove %s: %w", avatarPath, err)
			_ = system_model.CreateNotice(ctx, system_model.NoticeTask, fmt.Sprintf("delete user '%s': %v", u.Name, err))
		}
	}

	audit.Record(ctx, audit_model.UserDelete, u)

	return nil
}

// refuseLastAdmin locks u and refuses the deletion of the last regular administrator; call it first in a transaction. // slithub: BR-ORG-02-001
func refuseLastAdmin(ctx context.Context, u *user_model.User) error { // slithub: BR-ORG-02-001
	if err := slithub_adminflag.LockTarget(ctx, u); err != nil { // slithub: BR-ORG-02-001
		return err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	return slithub_adminflag.RefuseLastAdmin(ctx, u) // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

func deleteUserUnlinkedAttachments(ctx context.Context, u *user_model.User) error {
	attachments, err := repo_model.GetUnlinkedAttachmentsByUserID(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("GetUnlinkedAttachmentsByUserID: %w", err)
	}
	for _, attach := range attachments {
		if err := repo_model.DeleteAttachment(ctx, attach, true); err != nil {
			return fmt.Errorf("DeleteAttachment ID[%d]: %w", attach.ID, err)
		}
	}
	return nil
}

// DeleteInactiveUsers deletes all inactive users and their email addresses.
func DeleteInactiveUsers(ctx context.Context, olderThan time.Duration) error {
	inactiveUsers, err := user_model.GetInactiveUsers(ctx, olderThan)
	if err != nil {
		return err
	}
	inactiveUsers = slithub_scim_model.KeepDeprovisioned(ctx, inactiveUsers) // slithub: BR-IAM-03-017

	// FIXME: should only update authorized_keys file once after all deletions.
	for _, u := range inactiveUsers {
		if err = DeleteUser(ctx, u, false); err != nil {
			if user_model.IsErrDeleteLastAdminUser(err) { // slithub: BR-ORG-02-001
				log.Warn("Inactive user %q is the last site administrator, skipping deletion", u.Name) // slithub: BR-ORG-02-001
				continue                                                                               // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
			// Ignore inactive users that were ever active but then were set inactive by admin
			if repo_model.IsErrUserOwnRepos(err) || organization.IsErrUserHasOrgs(err) || packages_model.IsErrUserOwnPackages(err) {
				log.Warn("Inactive user %q has repositories, organizations or packages, skipping deletion: %v", u.Name, err)
				continue
			}
			select {
			case <-ctx.Done():
				return db.ErrCancelledf("when deleting inactive user %q", u.Name)
			default:
				return err
			}
		}
	}
	return nil // TODO: there could be still inactive users left, and the number would increase gradually
}
