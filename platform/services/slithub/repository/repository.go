// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repository holds the slithub repository rules shared by REST, web and GraphQL (F8).
package repository

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	issue_service "gitea.dev/services/issue"
	"gitea.dev/services/slithub/userclass/readonly"
)

// Readable returns the doer's permission, or util.ErrNotExist when doer may not see repo at all; a public-only
// token sees only public repositories (X-16: the one copy for setting, push rules, audit and GraphQL).
func Readable(ctx context.Context, doer *user_model.User, publicOnly bool, repo *repo_model.Repository) (access_model.Permission, error) {
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return perm, err
	}
	if publicOnly && !repo.IsPrivate { // slithub: BR-REPO-01-029
		internal, err := slithub_repovisibility_model.Stored(ctx, repo.ID) // slithub: BR-REPO-01-029
		if err != nil {                                                    // slithub: BR-REPO-01-029
			return perm, err // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
		if internal { // slithub: BR-REPO-01-029
			return perm, util.ErrNotExist // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	if !perm.HasAnyUnitAccessOrPublicAccess() || (publicOnly && (repo.IsPrivate || repo.Owner == nil || !repo.Owner.Visibility.IsPublic())) { // slithub: BR-CR-09-008 the REST public-only rule: a hidden owner too
		return perm, util.ErrNotExist
	}
	return perm, nil
}

// GetReadable returns the repository, or nil and no error when it does not exist or doer may not read it.
func GetReadable(ctx context.Context, doer *user_model.User, publicOnly bool, ownerName, name string) (*repo_model.Repository, error) {
	repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, ownerName, name)
	if repo_model.IsErrRepoNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if _, err := Readable(ctx, doer, publicOnly, repo); errors.Is(err, util.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return repo, nil
}

// CreateIssue creates an issue as doer in the repository with ID repoID.
func CreateIssue(ctx context.Context, doer *user_model.User, publicOnly bool, repoID int64, title, body string) (*issues_model.Issue, error) {
	notFound := util.ErrorWrap(util.ErrNotExist, "repository not found")
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if repo_model.IsErrRepoNotExist(err) {
		return nil, notFound
	} else if err != nil {
		return nil, err
	}
	perm, err := Readable(ctx, doer, publicOnly, repo)
	if errors.Is(err, util.ErrNotExist) {
		return nil, notFound
	} else if err != nil {
		return nil, err
	}
	if readonly.ReadOnlyByClass(ctx, repo, doer) { // an auditor reads but never writes (S27 D3, BR-IAM-04-026)
		return nil, util.ErrorWrap(util.ErrPermissionDenied, "auditors have read-only access to this repository")
	}
	if !perm.CanRead(unit.TypeIssues) {
		return nil, util.ErrorWrap(util.ErrPermissionDenied, "issues are not readable in this repository")
	}
	if repo.IsArchived {
		return nil, util.ErrorWrap(util.ErrPermissionDenied, "repository is archived")
	}
	if repo.IsBeingCreated() {
		return nil, util.ErrorWrap(util.ErrPermissionDenied, "Repository is being created, you could retry after it finished")
	}
	if err := CheckTitle(title); err != nil { // slithub: BR-CR-09-008
		return nil, err // slithub: BR-CR-09-008
	} // slithub: BR-CR-09-008
	issue := &issues_model.Issue{RepoID: repo.ID, Repo: repo, Title: title, PosterID: doer.ID, Poster: doer, Content: body}
	if err := issue_service.NewIssue(ctx, repo, issue, nil, nil, nil, nil); err != nil {
		if errors.Is(err, user_model.ErrBlockedUser) {
			return nil, util.ErrorWrap(util.ErrPermissionDenied, "issue: rule blocked: the repository owner has blocked you")
		}
		return nil, err
	}
	return issue, nil
}

// CheckTitle is the title rule of an issue or change request accepted through GraphQL. // slithub: BR-CR-09-008
func CheckTitle(title string) error { // slithub: BR-CR-09-008
	if strings.TrimSpace(title) == "" {
		return util.ErrorWrap(util.ErrUnprocessableContent, "title: rule required: title must not be empty")
	}
	maxLen := registry.Int(registry.KeyIssuesTitleMaxLength, registry.Scope{Kind: registry.ScopeInstance})
	if int64(utf8.RuneCountInString(title)) > maxLen {
		return util.ErrorWrap(util.ErrUnprocessableContent, "title: rule max_size: title is longer than %d characters", maxLen)
	}
	return nil // slithub: BR-CR-09-008
} // slithub: BR-CR-09-008
