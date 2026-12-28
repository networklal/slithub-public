// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"errors"
	"fmt"

	actions_model "gitea.dev/models/actions"
	activities_model "gitea.dev/models/activities"
	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	access_model "gitea.dev/models/perm/access"
	project_model "gitea.dev/models/project"
	repo_model "gitea.dev/models/repo"
	secret_model "gitea.dev/models/secret"
	slithub_approval_model "gitea.dev/models/slithub/approval"             // slithub: BR-CR-04-005
	slithub_apps_model "gitea.dev/models/slithub/apps"                     // slithub: BR-ORG-02-027
	slithub_checksource_model "gitea.dev/models/slithub/checksource"       // slithub: BR-REPO-05-007
	slithub_conversation_model "gitea.dev/models/slithub/conversation"     // slithub: BR-COLLAB-02-001
	slithub_environment_model "gitea.dev/models/slithub/environment"       // slithub: BR-PLANS-01-011
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue"         // slithub: BR-CR-05-017
	slithub_mergerule_model "gitea.dev/models/slithub/mergerule"           // slithub: BR-CR-04-008
	slithub_mirror_model "gitea.dev/models/slithub/mirror"                 // slithub: BR-REPO-03-029
	slithub_pullversion_model "gitea.dev/models/slithub/pullversion"       // slithub: BR-CR-02-012
	slithub_rebasenote_model "gitea.dev/models/slithub/rebasenote"         // slithub: BR-CR-05-028
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"     // slithub: BR-ORG-03-005
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"           // slithub: BR-SEARCH-01-023
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"   // slithub: BR-CR-03-001
	slithub_role_model "gitea.dev/models/slithub/role"                     // slithub: BR-IAM-04-001
	slithub_rulesuite_model "gitea.dev/models/slithub/rulesuite"           // slithub: BR-REPO-05-030
	slithub_scanfinding_model "gitea.dev/models/slithub/scanfinding"       // slithub: BR-CR-02-019
	slithub_secalert_model "gitea.dev/models/slithub/secalert"             // slithub: BR-IAM-04-003
	slithub_share_model "gitea.dev/models/slithub/share"                   // slithub: BR-ORG-02-027
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/models/webhook"
	actions_module "gitea.dev/modules/actions"
	"gitea.dev/modules/git"
	"gitea.dev/modules/globallock" // slithub: BR-ORG-03-005
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/log"
	"gitea.dev/modules/storage"
	actions_service "gitea.dev/services/actions"
	asymkey_service "gitea.dev/services/asymkey"
	issue_service "gitea.dev/services/issue"

	slithub_branchrule_model "gitea.dev/models/slithub/branchrule" // slithub: BR-REPO-05-001
	"xorm.io/builder"
)

func deleteDBRepository(ctx context.Context, repoID int64) error {
	if cnt, err := db.GetEngine(ctx).ID(repoID).Delete(&repo_model.Repository{}); err != nil {
		return err
	} else if cnt != 1 {
		return repo_model.ErrRepoNotExist{
			ID:        repoID,
			OwnerName: "",
			Name:      "",
		}
	}
	return nil
}

// DeleteRepositoryDirectly deletes a repository for a user or organization.
func DeleteRepositoryDirectly(ctx context.Context, repoID int64, ignoreOrgTeams ...bool) error {
	if db.InTransaction(ctx) {
		return errors.New("DeleteRepositoryDirectly must not be called within a transaction, it deletes storage once its own transaction commits")
	}
	locked, release, err := globallock.TryLock(ctx, getRepoWorkingLockKey(repoID)) // slithub: BR-ORG-03-005: no delete behind a transfer start, accept or rename (X17l, A-319)
	if err != nil {                                                                // slithub: BR-ORG-03-005
		return err // slithub: BR-ORG-03-005
	} else if !locked { // slithub: BR-ORG-03-005
		return errors.New("repository is busy") // slithub: BR-ORG-03-005
	} // slithub: BR-ORG-03-005
	defer release() // slithub: BR-ORG-03-005: held through storage removal
	ctx, committer, err := db.TxContext(ctx)
	if err != nil {
		return err
	}
	defer committer.Close()
	sess := db.GetEngine(ctx)
	if err := slithub_repodeletion_model.Delete(ctx, repoID); err != nil { // slithub: BR-ORG-03-005
		return err // slithub: BR-ORG-03-005
	} // slithub: BR-ORG-03-005
	if err := slithub_role_model.DeleteTargetRows(ctx, "repo", repoID); err != nil { // slithub: BR-IAM-04-001
		return fmt.Errorf("DeleteTargetRows: %w", err) // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	if err := slithub_secalert_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-IAM-04-003
		return fmt.Errorf("secalert.DeleteRepoRows: %w", err) // slithub: BR-IAM-04-003
	} // slithub: BR-IAM-04-003
	if err := slithub_share_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-ORG-02-027
		return fmt.Errorf("share.DeleteRepoRows: %w", err) // slithub: BR-ORG-02-027
	} // slithub: BR-ORG-02-027
	if err := slithub_apps_model.DeleteRepoInstallationRows(ctx, repoID); err != nil { // slithub: BR-ORG-02-027
		return fmt.Errorf("apps.DeleteRepoInstallationRows: %w", err) // slithub: BR-ORG-02-027
	} // slithub: BR-ORG-02-027
	if err := slithub_pullversion_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-02-012
		return fmt.Errorf("pullversion.DeleteRepoRows: %w", err) // slithub: BR-CR-02-012
	} // slithub: BR-CR-02-012
	if err := slithub_conversation_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-COLLAB-02-001
		return fmt.Errorf("conversation.DeleteRepoRows: %w", err) // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	if err := slithub_reviewcomment_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-03-001
		return fmt.Errorf("reviewcomment.DeleteRepoRows: %w", err) // slithub: BR-CR-03-001
	} // slithub: BR-CR-03-001
	if err := slithub_approval_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-04-005
		return fmt.Errorf("approval.DeleteRepoRows: %w", err) // slithub: BR-CR-04-005
	} // slithub: BR-CR-04-005
	if err := slithub_mergerule_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-04-008
		return fmt.Errorf("mergerule.DeleteRepoRows: %w", err) // slithub: BR-CR-04-008
	} // slithub: BR-CR-04-008
	if err := slithub_repovisibility_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-REPO-01-029
		return fmt.Errorf("repovisibility.DeleteRepoRows: %w", err) // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	if err := slithub_checksource_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-REPO-05-007
		return fmt.Errorf("checksource.DeleteRepoRows: %w", err) // slithub: BR-REPO-05-007
	} // slithub: BR-REPO-05-007
	if err := slithub_branchrule_model.DeleteByRepo(ctx, repoID); err != nil { // slithub: BR-REPO-05-001
		return fmt.Errorf("branchrule.DeleteByRepo: %w", err) // slithub: BR-REPO-05-001
	} // slithub: BR-REPO-05-001
	if err := slithub_branchrule_model.DeleteEntriesByRepo(ctx, repoID); err != nil { // slithub: BR-REPO-05-013
		return fmt.Errorf("branchrule.DeleteEntriesByRepo: %w", err) // slithub: BR-REPO-05-013
	} // slithub: BR-REPO-05-013
	if err := slithub_rulesuite_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-REPO-05-030
		return fmt.Errorf("rulesuite.DeleteRepoRows: %w", err) // slithub: BR-REPO-05-030
	} // slithub: BR-REPO-05-030
	if err := slithub_mergequeue_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-05-017
		return fmt.Errorf("mergequeue.DeleteRepoRows: %w", err) // slithub: BR-CR-05-017
	} // slithub: BR-CR-05-017
	if err := slithub_rebasenote_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-05-028
		return fmt.Errorf("rebasenote.DeleteRepoRows: %w", err) // slithub: BR-CR-05-028
	} // slithub: BR-CR-05-028
	if err := slithub_scanfinding_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-CR-02-019
		return fmt.Errorf("scanfinding.DeleteRepoRows: %w", err) // slithub: BR-CR-02-019
	} // slithub: BR-CR-02-019
	if err := slithub_environment_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-PLANS-01-011
		return fmt.Errorf("environment.DeleteRepoRows: %w", err) // slithub: BR-PLANS-01-011
	} // slithub: BR-PLANS-01-011
	if err := slithub_repoindex_model.DeleteRepoRows(ctx, repoID); err != nil { // slithub: BR-SEARCH-01-023
		return err // slithub: BR-SEARCH-01-023
	} // slithub: BR-SEARCH-01-023

	repo := &repo_model.Repository{}
	has, err := sess.ID(repoID).Get(repo)
	if err != nil {
		return err
	} else if !has {
		return repo_model.ErrRepoNotExist{
			ID:        repoID,
			OwnerName: "",
			Name:      "",
		}
	}

	// Query the action tasks of this repo, they will be needed after they have been deleted to remove the logs
	tasks, err := db.Find[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{RepoID: repoID})
	if err != nil {
		return fmt.Errorf("find actions tasks of repo %v: %w", repoID, err)
	}

	// Query the artifacts of this repo, they will be needed after they have been deleted to remove artifacts files in ObjectStorage
	artifacts, err := db.Find[actions_model.ActionArtifact](ctx, actions_model.FindArtifactsOptions{RepoID: repoID})
	if err != nil {
		return fmt.Errorf("list actions artifacts of repo %v: %w", repoID, err)
	}

	// In case owner is a organization, we have to change repo specific teams
	// if ignoreOrgTeams is not true
	var org *user_model.User
	if len(ignoreOrgTeams) == 0 || !ignoreOrgTeams[0] {
		if org, err = user_model.GetUserByID(ctx, repo.OwnerID); err != nil {
			return err
		}
	}

	// Delete Deploy Keys
	deleted, err := asymkey_service.DeleteRepoDeployKeys(ctx, repoID)
	if err != nil {
		return err
	}
	needRewriteKeysFile := deleted > 0

	if err := deleteDBRepository(ctx, repoID); err != nil {
		return err
	}

	if org != nil && org.IsOrganization() {
		teams, err := organization.FindOrgTeams(ctx, org.ID)
		if err != nil {
			return err
		}
		for _, t := range teams {
			if !organization.HasTeamRepo(ctx, t.OrgID, t.ID, repoID) {
				continue
			} else if err = removeRepositoryFromTeam(ctx, t, repo, false); err != nil {
				return err
			}
		}
	}

	attachments := make([]*repo_model.Attachment, 0, 20)
	if err = sess.Join("INNER", "`release`", "`release`.id = `attachment`.release_id").
		Where("`release`.repo_id = ?", repoID).
		Find(&attachments); err != nil {
		return err
	}
	releaseAttachments := make([]string, 0, len(attachments))
	for i := 0; i < len(attachments); i++ {
		releaseAttachments = append(releaseAttachments, attachments[i].RelativePath())
	}

	if _, err := db.Exec(ctx, "UPDATE `user` SET num_stars=num_stars-1 WHERE id IN (SELECT `uid` FROM `star` WHERE repo_id = ?)", repo.ID); err != nil {
		return err
	}

	if _, err := db.GetEngine(ctx).In("hook_id", builder.Select("id").From("webhook").Where(builder.Eq{"webhook.repo_id": repo.ID})).
		Delete(&webhook.HookTask{}); err != nil {
		return err
	}

	// CleanupEphemeralRunnersByPickedTaskOfRepo deletes ephemeral global/org/user that have started any task of this repo
	// The cannot pick a second task hardening for ephemeral runners expect that task objects remain available until runner deletion
	// This method will delete affected ephemeral global/org/user runners
	// &actions_model.ActionRunner{RepoID: repoID} does only handle ephemeral repository runners
	if err := actions_service.CleanupEphemeralRunnersByPickedTaskOfRepo(ctx, repoID); err != nil {
		return fmt.Errorf("cleanupEphemeralRunners: %w", err)
	}

	if err := db.DeleteBeans(ctx,
		&access_model.Access{RepoID: repo.ID},
		&activities_model.Action{RepoID: repo.ID},
		&repo_model.Collaboration{RepoID: repoID},
		&issues_model.Comment{RefRepoID: repoID},
		&git_model.CommitStatus{RepoID: repoID},
		&git_model.CommitStatusIndex{RepoID: repoID},
		&git_model.CommitStatusSummary{RepoID: repoID},
		&git_model.Branch{RepoID: repoID},
		&git_model.RenamedBranch{RepoID: repoID},
		&git_model.LFSLock{RepoID: repoID},
		&repo_model.LanguageStat{RepoID: repoID},
		&repo_model.RepoLicense{RepoID: repoID},
		&issues_model.Milestone{RepoID: repoID},
		&repo_model.Mirror{RepoID: repoID},
		&activities_model.Notification{RepoID: repoID},
		&git_model.ProtectedBranch{RepoID: repoID},
		&git_model.ProtectedTag{RepoID: repoID},
		&repo_model.PushMirror{RepoID: repoID},
		&slithub_mirror_model.MirrorSSH{RepoID: repoID}, // slithub: BR-REPO-03-029
		&repo_model.Release{RepoID: repoID},
		&repo_model.RepoIndexerStatus{RepoID: repoID},
		&repo_model.Redirect{RedirectRepoID: repoID},
		&repo_model.RepoTransfer{RepoID: repoID}, // this column doesn't have index, maybe it's fine since the table shouldn't be too large.
		&repo_model.RepoUnit{RepoID: repoID},
		&repo_model.Star{RepoID: repoID},
		&admin_model.Task{RepoID: repoID},
		&repo_model.Watch{RepoID: repoID},
		&webhook.Webhook{RepoID: repoID},
		&secret_model.Secret{RepoID: repoID},
		&actions_model.ActionVariable{RepoID: repoID},
		&actions_model.ActionTaskStep{RepoID: repoID},
		&actions_model.ActionTask{RepoID: repoID},
		&actions_model.ActionRunJob{RepoID: repoID},
		&actions_model.ActionRun{RepoID: repoID},
		&actions_model.ActionRunAttempt{RepoID: repoID},
		&actions_model.ActionRunner{RepoID: repoID},
		&actions_model.ActionScheduleSpec{RepoID: repoID},
		&actions_model.ActionSchedule{RepoID: repoID},
		&actions_model.ActionArtifact{RepoID: repoID},
		&actions_model.ActionRunJobSummary{RepoID: repoID},
		&actions_model.ActionRunnerToken{RepoID: repoID},
		&actions_model.ActionTasksVersion{RepoID: repoID},
		&actions_model.ActionScopedWorkflowSource{SourceRepoID: repoID},
		&issues_model.IssuePin{RepoID: repoID},
	); err != nil {
		return fmt.Errorf("deleteBeans: %w", err)
	}

	// Delete Labels and related objects
	if err := issues_model.DeleteLabelsByRepoID(ctx, repoID); err != nil {
		return err
	}

	// Delete Pulls and related objects
	if err := issues_model.DeletePullsByBaseRepoID(ctx, repoID); err != nil {
		return err
	}

	// Delete Issues and related objects
	var attachmentPaths []string
	if attachmentPaths, err = issue_service.DeleteIssuesByRepoID(ctx, repoID); err != nil {
		return err
	}

	// Delete issue index
	if err := db.DeleteResourceIndex(ctx, "issue_index", repoID); err != nil {
		return err
	}

	if repo.IsFork {
		if _, err := db.Exec(ctx, "UPDATE `repository` SET num_forks=num_forks-1 WHERE id=?", repo.ForkID); err != nil {
			return fmt.Errorf("decrease fork count: %w", err)
		}
	}

	if _, err := db.Exec(ctx, "UPDATE `user` SET num_repos=num_repos-1 WHERE id=?", repo.OwnerID); err != nil {
		return err
	}

	if len(repo.Topics) > 0 {
		if err := repo_model.RemoveTopicsFromRepo(ctx, repo.ID); err != nil {
			return err
		}
	}

	if err := project_model.DeleteProjectByRepoID(ctx, repoID); err != nil {
		return fmt.Errorf("unable to delete projects for repo[%d]: %w", repoID, err)
	}

	// Remove LFS objects
	var lfsObjects []*git_model.LFSMetaObject
	if err = sess.Where("repository_id=?", repoID).Find(&lfsObjects); err != nil {
		return err
	}

	lfsPaths := make([]string, 0, len(lfsObjects))
	for _, v := range lfsObjects {
		count, err := db.CountByBean(ctx, &git_model.LFSMetaObject{Pointer: lfs.Pointer{Oid: v.Oid}})
		if err != nil {
			return err
		}
		if count > 1 {
			continue
		}

		lfsPaths = append(lfsPaths, v.RelativePath())
	}

	if _, err := db.DeleteByBean(ctx, &git_model.LFSMetaObject{RepositoryID: repoID}); err != nil {
		return err
	}

	// Remove archives
	var archives []*repo_model.RepoArchiver
	if err = sess.Where("repo_id=?", repoID).Find(&archives); err != nil {
		return err
	}

	archivePaths := make([]string, 0, len(archives))
	for _, v := range archives {
		archivePaths = append(archivePaths, v.RelativePath())
	}

	if _, err := db.DeleteByBean(ctx, &repo_model.RepoArchiver{RepoID: repoID}); err != nil {
		return err
	}

	if repo.NumForks > 0 {
		if _, err = sess.Exec("UPDATE `repository` SET fork_id=0,is_fork=? WHERE fork_id=?", false, repo.ID); err != nil {
			log.Error("reset 'fork_id' and 'is_fork': %v", err)
		}
	}

	// Get all attachments with both issue_id and release_id are zero
	var newAttachments []*repo_model.Attachment
	if err := sess.Where(builder.Eq{
		"repo_id":    repo.ID,
		"issue_id":   0,
		"release_id": 0,
	}).Find(&newAttachments); err != nil {
		return err
	}

	newAttachmentPaths := make([]string, 0, len(newAttachments))
	for _, attach := range newAttachments {
		newAttachmentPaths = append(newAttachmentPaths, attach.RelativePath())
	}

	if _, err := sess.Where("repo_id=?", repo.ID).Delete(new(repo_model.Attachment)); err != nil {
		return err
	}

	// unlink packages linked to this repository
	if err = packages_model.UnlinkRepositoryFromAllPackages(ctx, repoID); err != nil {
		return err
	}

	if err = committer.Commit(); err != nil {
		return err
	}

	committer.Close()

	if needRewriteKeysFile {
		if err := asymkey_service.RewriteAllPublicKeys(ctx); err != nil {
			log.Error("RewriteAllPublicKeys failed: %v", err)
		}
	}

	// We should always delete the files after the database transaction succeed. If
	// we delete the file but the database rollback, the repository will be broken.

	// Remove repository files.
	if err := git.DeleteRepository(ctx, repo); err != nil {
		desc := fmt.Sprintf("Delete repository files (%s): %v", repo.FullName(), err)
		if err = system_model.CreateNotice(graceful.GetManager().ShutdownContext(), system_model.NoticeRepository, desc); err != nil {
			log.Error("CreateRepositoryNotice: %v", err)
		}
	}

	// Remove wiki files if it exists.
	if err := git.DeleteRepository(ctx, repo.WikiStorageRepo()); err != nil {
		desc := fmt.Sprintf("Delete wiki repository files (%s): %v", repo.FullName(), err)
		// Note we use the db.DefaultContext here rather than passing in a context as the context may be cancelled
		if err = system_model.CreateNotice(graceful.GetManager().ShutdownContext(), system_model.NoticeRepository, desc); err != nil {
			log.Error("CreateRepositoryNotice: %v", err)
		}
	}

	// Remove archives
	for _, archive := range archivePaths {
		system_model.RemoveStorageWithNotice(ctx, storage.RepoArchives, "Delete repo archive file", archive)
	}

	// Remove lfs objects
	for _, lfsObj := range lfsPaths {
		system_model.RemoveStorageWithNotice(ctx, storage.LFS, "Delete orphaned LFS file", lfsObj)
	}

	// Remove issue attachment files.
	for _, attachment := range attachmentPaths {
		system_model.RemoveStorageWithNotice(ctx, storage.Attachments, "Delete issue attachment", attachment)
	}

	// Remove release attachment files.
	for _, releaseAttachment := range releaseAttachments {
		system_model.RemoveStorageWithNotice(ctx, storage.Attachments, "Delete release attachment", releaseAttachment)
	}

	// Remove attachment with no issue_id and release_id.
	for _, newAttachment := range newAttachmentPaths {
		system_model.RemoveStorageWithNotice(ctx, storage.Attachments, "Delete issue attachment", newAttachment)
	}

	if len(repo.Avatar) > 0 {
		if err := storage.RepoAvatars.Delete(repo.CustomAvatarRelativePath()); err != nil {
			log.Error("remove avatar file %q: %v", repo.CustomAvatarRelativePath(), err)
			// go on
		}
	}

	// Finally, delete action logs after the actions have already been deleted to avoid new log files
	for _, task := range tasks {
		err := actions_module.RemoveLogs(ctx, task.LogInStorage, task.LogFilename)
		if err != nil {
			log.Error("remove log file %q: %v", task.LogFilename, err)
			// go on
		}
	}

	// delete actions artifacts in ObjectStorage after the repo have already been deleted
	for _, art := range artifacts {
		if err := storage.ActionsArtifacts.Delete(art.StoragePath); err != nil {
			log.Error("remove artifact file %q: %v", art.StoragePath, err)
			// go on
		}
	}

	return nil
}

// DeleteOwnerRepositoriesDirectly calls DeleteRepositoryDirectly for all repos of the given owner
func DeleteOwnerRepositoriesDirectly(ctx context.Context, owner *user_model.User) error {
	for {
		repos, _, err := repo_model.GetUserRepositories(ctx, repo_model.SearchRepoOptions{
			ListOptions: db.ListOptions{
				PageSize: repo_model.RepositoryListDefaultPageSize,
				Page:     1,
			},
			Private: true,
			OwnerID: owner.ID,
			Actor:   owner,
		})
		if err != nil {
			return fmt.Errorf("GetUserRepositories: %w", err)
		}
		if len(repos) == 0 {
			break
		}
		for _, repo := range repos {
			if err := DeleteRepositoryDirectly(ctx, repo.ID); err != nil {
				return fmt.Errorf("unable to delete repository %s for %s[%d]. Error: %w", repo.Name, owner.Name, owner.ID, err)
			}
		}
	}
	return nil
}
