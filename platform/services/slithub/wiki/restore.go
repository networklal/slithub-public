// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wiki

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"

	"gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/util"
	wiki_service "gitea.dev/services/wiki"
)

// ErrRestoreNoChange refuses a restore of the content the page already has.
var ErrRestoreNoChange = errors.New("wiki: this version is already the current content")

var commitIDPattern = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

const maxPageBytes = 5 << 20 // the size the wiki view reads

func pageContent(ctx context.Context, gitRepo *git.Repository, entry *git.TreeEntry) ([]byte, error) {
	reader, err := entry.Blob(gitRepo).DataAsync(ctx)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return util.ReadWithLimit(reader, maxPageBytes+1)
}

type restorePlan struct {
	target           wiki_service.WebPath
	ext, content, id string
	isNew            bool
}

func planRestore(ctx context.Context, repo *repo_model.Repository, page wiki_service.WebPath, sha string) (*restorePlan, error) {
	if !commitIDPattern.MatchString(sha) {
		return nil, ErrNotFound
	}
	if exist, err := git.IsRepositoryExist(ctx, repo.WikiStorageRepo()); err != nil {
		return nil, err
	} else if !exist {
		return nil, ErrNotFound
	}
	gitRepo, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	if err != nil {
		return nil, err
	}
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(ctx, sha) // fails for anything that is no commit of the wiki
	if err != nil {
		return nil, ErrNotFound
	}
	entry, gitPath, err := wikipage.FindPage(ctx, gitRepo, commit, string(page))
	if err != nil {
		return nil, err
	} else if entry == nil {
		return nil, ErrNotFound
	}
	data, err := pageContent(ctx, gitRepo, entry)
	if err != nil {
		return nil, err
	} else if len(data) > maxPageBytes {
		return nil, ErrNotFound // never restore a cut page
	}
	plan := &restorePlan{target: page, ext: path.Ext(gitPath), content: string(data), id: commit.ID.String()}

	head, err := gitRepo.GetBranchCommit(ctx, repo.DefaultWikiBranch)
	if err != nil {
		return nil, err
	}
	current, currentPath, err := wikipage.FindPage(ctx, gitRepo, head, string(page))
	if err != nil {
		return nil, err
	}
	if current == nil {
		if moved, ok := wikipage.RedirectTarget(ctx, gitRepo, head, string(page)); ok {
			plan.target = wiki_service.WebPath(moved)
			if current, currentPath, err = wikipage.FindPage(ctx, gitRepo, head, moved); err != nil {
				return nil, err
			}
		}
	}
	if current == nil {
		plan.isNew = true
		return plan, nil
	}
	data, err = pageContent(ctx, gitRepo, current)
	if err != nil {
		return nil, err
	}
	if path.Ext(currentPath) == plan.ext && string(data) == plan.content {
		return plan, ErrRestoreNoChange
	}
	return plan, nil
}

// Restore writes a new commit that gives the page the content and format it had in sha. It returns the page
// written and the commit message. History is never rewritten.
func Restore(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, page wiki_service.WebPath, sha string) (wiki_service.WebPath, string, error) {
	if err := checkWrite(ctx, doer, repo); err != nil {
		return "", "", err
	}
	plan, err := planRestore(ctx, repo, page, sha)
	if err != nil {
		return "", "", err
	}
	message := "Restore " + wikipage.DisplayPath(string(page)) + " to " + plan.id[:7]
	err = wiki_service.SaveWikiPage(ctx, doer, repo, plan.target, plan.target, plan.content, message, plan.isNew,
		wikipage.SaveExtras{Ext: plan.ext})
	return plan.target, message, err
}

// RestoreTarget is one page a wiki commit left present.
type RestoreTarget struct {
	Title, WebPath string
}

// RestoreTargets lists the pages of a wiki commit that doer may restore to it.
func RestoreTargets(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access.Permission, gitRepo *git.Repository, sha string, isWiki bool) []RestoreTarget {
	if !isWiki || doer == nil || !perm.CanWrite(unit.TypeWiki) || repo.IsArchived || repo.IsMirror {
		return nil
	}
	changes, err := wikipage.Changes(ctx, gitRepo, sha)
	if err != nil {
		log.Error("wiki restore targets: %v", err)
		return nil
	}
	exts := wikipage.PageExts()
	var targets []RestoreTarget
	for _, c := range changes {
		if limit := setting.Git.MaxGitDiffFiles; limit > -1 && len(targets) >= limit { // -1 is no limit, as for the diff
			break // no more forms than the diff of this page shows files
		}
		ext := path.Ext(c.Path)
		if c.Status == 'D' || strings.HasPrefix(c.Path, "uploads/") || strings.HasPrefix(c.Path, ".slithub/") || !util.SliceContainsString(exts, ext) {
			continue
		}
		if webPath, ok := wikipage.PagePathOf(c.Path); ok {
			targets = append(targets, RestoreTarget{Title: wikipage.DisplayPath(webPath), WebPath: webPath})
		}
	}
	return targets
}
