// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"fmt"
	"strings"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	notify_service "gitea.dev/services/notify"

	slithub_branchrule_model "gitea.dev/models/slithub/branchrule"   // slithub: BR-REPO-05-001
	slithub_checksource_model "gitea.dev/models/slithub/checksource" // slithub: BR-REPO-05-007
	slithub_limit "gitea.dev/modules/slithub/limit"                  // slithub: BR-PLANS-06-007
	slithub_refname "gitea.dev/services/slithub/refname"             // slithub: BR-REPO-03-004
)

// GenerateIssueLabels generates issue labels from a template repository
func GenerateIssueLabels(ctx context.Context, templateRepo, generateRepo *repo_model.Repository) error {
	templateLabels, err := issues_model.GetLabelsByRepoID(ctx, templateRepo.ID, "", db.ListOptions{})
	if err != nil {
		return err
	}
	// Prevent insert being called with an empty slice which would result in
	// err "no element on slice when insert".
	if len(templateLabels) == 0 {
		return nil
	}

	newLabels := make([]*issues_model.Label, 0, len(templateLabels))
	for _, templateLabel := range templateLabels {
		newLabels = append(newLabels, &issues_model.Label{
			RepoID:         generateRepo.ID,
			Name:           templateLabel.Name,
			Exclusive:      templateLabel.Exclusive,
			ExclusiveOrder: templateLabel.ExclusiveOrder,
			Description:    templateLabel.Description,
			Color:          templateLabel.Color,
		})
	}
	return db.Insert(ctx, newLabels)
}

func GenerateProtectedBranch(ctx context.Context, templateRepo, generateRepo *repo_model.Repository) error {
	return db.WithTx(ctx, func(ctx context.Context) error { // slithub: BR-REPO-05-007 checksource.Replace needs a transaction
		return generateProtectedBranch(ctx, templateRepo, generateRepo) // slithub: BR-REPO-05-007
	}) // slithub: BR-REPO-05-007
} // slithub: BR-REPO-05-007

func generateProtectedBranch(ctx context.Context, templateRepo, generateRepo *repo_model.Repository) error { // slithub: BR-REPO-05-007
	templateBranches, err := git_model.FindRepoProtectedBranchRules(ctx, templateRepo.ID)
	if err != nil {
		return err
	}
	for _, templateBranch := range templateBranches {
		if skip, err := slithub_branchrule_model.IsDefault(ctx, templateBranch); err != nil { // slithub: BR-REPO-05-001
			return err // slithub: BR-REPO-05-001
		} else if skip { // slithub: BR-REPO-05-001 the new repository gets its own default rule (D12)
			continue // slithub: BR-REPO-05-001
		} // slithub: BR-REPO-05-001
		pins, err := slithub_checksource_model.ListByRule(ctx, templateBranch.ID) // slithub: BR-REPO-05-007 before the ID is reset
		if err != nil {                                                           // slithub: BR-REPO-05-007
			return err // slithub: BR-REPO-05-007
		} // slithub: BR-REPO-05-007
		templateBranch.ID = 0
		templateBranch.RepoID = generateRepo.ID
		templateBranch.UpdatedUnix = 0
		templateBranch.CreatedUnix = 0
		if err := db.Insert(ctx, templateBranch); err != nil { // slithub: BR-REPO-05-007 one by one, a slice insert gives no ID back
			return err // slithub: BR-REPO-05-007
		} // slithub: BR-REPO-05-007
		if len(pins) == 0 { // slithub: BR-REPO-05-007
			continue // slithub: BR-REPO-05-007
		} // slithub: BR-REPO-05-007
		copied := make(map[string]int64, len(pins)) // slithub: BR-REPO-05-007
		for _, pin := range pins {                  // slithub: BR-REPO-05-007
			copied[pin.Context] = pin.SourceUserID // slithub: BR-REPO-05-007
		} // slithub: BR-REPO-05-007
		if err := slithub_checksource_model.Replace(ctx, generateRepo.ID, templateBranch.ID, copied); err != nil { // slithub: BR-REPO-05-007
			return err // slithub: BR-REPO-05-007
		} // slithub: BR-REPO-05-007
	}
	return nil // slithub: BR-REPO-05-007
}

// GenerateRepository generates a repository from a template
func GenerateRepository(ctx context.Context, doer, owner *user_model.User, templateRepo *repo_model.Repository, opts GenerateRepoOptions) (_ *repo_model.Repository, err error) {
	if opts.DefaultBranch != "" { // slithub: BR-REPO-03-004
		if err := slithub_refname.CheckBranch(opts.DefaultBranch); err != nil { // slithub: BR-REPO-03-004
			return nil, err // slithub: BR-REPO-03-004
		} // slithub: BR-REPO-03-004
	} // slithub: BR-REPO-03-004
	if !doer.CanCreateRepoIn(owner) {
		return nil, repo_model.ErrReachLimitOfRepo{
			Limit: owner.MaxRepoCreation,
		}
	}
	if err := slithub_limit.CountRepo(ctx, doer.ID, false); err != nil { // slithub: BR-PLANS-06-007
		return nil, err // slithub: BR-PLANS-06-007
	} // slithub: BR-PLANS-06-007

	generateRepo := &repo_model.Repository{
		OwnerID:          owner.ID,
		Owner:            owner,
		OwnerName:        owner.Name,
		Name:             opts.Name,
		LowerName:        strings.ToLower(opts.Name),
		Description:      opts.Description,
		DefaultBranch:    opts.DefaultBranch,
		IsPrivate:        opts.Private,
		IsEmpty:          !opts.GitContent || templateRepo.IsEmpty,
		IsFsckEnabled:    templateRepo.IsFsckEnabled,
		TemplateID:       templateRepo.ID,
		TrustModel:       templateRepo.TrustModel,
		ObjectFormatName: templateRepo.ObjectFormatName,
		Status:           repo_model.RepositoryBeingMigrated,
	}

	// 1 - Create the repository in the database
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return createRepositoryInDB(ctx, doer, owner, generateRepo, false)
	}); err != nil {
		return nil, err
	}

	// last - clean up the repository if something goes wrong
	defer func() {
		if err != nil {
			// we can not use `ctx` because it may be canceled or timed out
			cleanupRepository(generateRepo)
		}
	}()

	// 2 - check whether the repository with the same storage exists
	isExist, err := git.IsRepositoryExist(ctx, generateRepo)
	if err != nil {
		log.Error("Unable to check if %s exists. Error: %v", generateRepo.FullName(), err)
		return nil, err
	}
	if isExist {
		// Don't return directly, we need err in defer to cleanupRepository
		err = repo_model.ErrRepoFilesAlreadyExist{
			Uname: generateRepo.OwnerName,
			Name:  generateRepo.Name,
		}
		return nil, err
	}

	// 3 -Init git bare new repository.
	if err = git.InitRepository(ctx, generateRepo, generateRepo.ObjectFormatName); err != nil {
		return nil, fmt.Errorf("git.InitRepository: %w", err)
	} else if err = git.CreateDelegateHooks(ctx, generateRepo); err != nil {
		return nil, fmt.Errorf("createDelegateHooks: %w", err)
	}

	// 4 - Update the git repository
	if err = updateGitRepoAfterCreate(ctx, generateRepo); err != nil {
		return nil, fmt.Errorf("updateGitRepoAfterCreate: %w", err)
	}

	// 5 - generate the repository contents according to the template
	// Git Content
	if opts.GitContent && !templateRepo.IsEmpty {
		if err = GenerateGitContent(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// Topics
	if opts.Topics {
		if err = repo_model.GenerateTopics(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// Git Hooks
	if opts.GitHooks {
		if err = GenerateGitHooks(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// Webhooks
	if opts.Webhooks {
		if err = GenerateWebhooks(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// Avatar
	if opts.Avatar && len(templateRepo.Avatar) > 0 {
		if err = generateAvatar(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// Issue Labels
	if opts.IssueLabels {
		if err = GenerateIssueLabels(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	if opts.ProtectedBranch {
		if err = GenerateProtectedBranch(ctx, templateRepo, generateRepo); err != nil {
			return nil, err
		}
	}

	// 6 - update repository status to be ready
	generateRepo.Status = repo_model.RepositoryReady
	if err = repo_model.UpdateRepositoryColsWithAutoTime(ctx, generateRepo, "status"); err != nil {
		return nil, fmt.Errorf("UpdateRepositoryCols: %w", err)
	}

	notify_service.CreateRepository(ctx, doer, owner, generateRepo)

	return generateRepo, nil
}
