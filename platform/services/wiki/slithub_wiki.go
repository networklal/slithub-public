// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wiki // slithub: BR-COLLAB-03-005

import (
	"context"
	"errors"
	"path"
	"slices"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/util"
)

// SaveWikiPage is AddWikiPage and EditWikiPage with a page format and attachments.
func SaveWikiPage(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, oldWikiName, newWikiName WebPath, content, message string, isNew bool, extras wikipage.SaveExtras) error {
	return updateWikiPage(ctx, doer, repo, oldWikiName, newWikiName, content, message, isNew, extras)
}

// stageError turns a path error of the page itself into the upstream errors callers already answer.
func stageError(err error) error {
	var conflict wikipage.ErrPathConflict
	var refused wikipage.ErrPathRefused
	switch {
	case errors.As(err, &conflict) && !conflict.Attachment:
		return repo_model.ErrWikiAlreadyExist{Title: conflict.Path}
	case errors.As(err, &refused) && !refused.Attachment:
		return repo_model.ErrWikiReservedName{Title: refused.Path}
	}
	return err
}

// planWikiSave finds the old page file and names the new one (RW-4, RW-5). The caller adds the content.
func planWikiSave(ctx context.Context, gitRepo *git.Repository, branch string, oldWikiName, newWikiName WebPath, isNew bool, extras wikipage.SaveExtras) (plan wikipage.SavePlan, err error) {
	find := func(name WebPath) (string, error) {
		_, p, err := wikipage.FindInIndex(ctx, gitRepo, branch, string(name))
		return p, err
	}
	oldPath := ""
	if !isNew {
		if oldPath, err = find(oldWikiName); err != nil {
			return plan, err
		}
	}
	ext := extras.Ext
	if ext == "" {
		ext = util.IfZero(path.Ext(oldPath), ".md")
	}

	newPath, taken := wikipage.GitBase(string(newWikiName))+ext, ""
	switch {
	case !isNew && oldWikiName == newWikiName && oldPath != "":
		// an unchanged name keeps its file, so only another format can hit an existing page
		if newPath = wikipage.TrimExt(oldPath) + ext; newPath != oldPath {
			files, err := gitRepo.LsFiles(ctx)
			if err != nil {
				return plan, err
			}
			if slices.Contains(files, newPath) {
				taken = newPath
			}
		}
	default:
		// updateWikiPage leaves an unchanged name unchecked, which holds only for a page that exists
		if !isNew && oldWikiName == newWikiName {
			if err := validateWebPath(newWikiName); err != nil {
				return plan, err
			}
		}
		if taken, err = find(newWikiName); err != nil {
			return plan, err
		}
		if !isNew && taken == oldPath {
			taken = ""
		}
	}
	if taken != "" {
		return plan, repo_model.ErrWikiAlreadyExist{Title: taken}
	}

	dir := wikipage.UploadDir(newPath)
	for _, a := range extras.Attachments {
		a.Path = dir + "/" + a.Path
		plan.Attachments = append(plan.Attachments, a)
	}
	plan.OldPath, plan.NewPath, plan.Redirects = oldPath, newPath, true
	return plan, nil
}
