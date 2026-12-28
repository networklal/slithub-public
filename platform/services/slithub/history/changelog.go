// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-051

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/git"
	"gitea.dev/modules/util"
	release_service "gitea.dev/services/release"
	slithub_pullview "gitea.dev/services/slithub/pullview"
)

// maxChangelogCommits bounds the commits a changelog call walks (and so the change-request lookups of the notes).
const maxChangelogCommits = 10000 // A-50: robustness bound of the changelog walk, no BRD row or operator sets it

// ErrMissingRefs is returned when the changelog call lacks the from or to ref (422).
type ErrMissingRefs struct{}

func (ErrMissingRefs) Error() string { return "from and to are required" }

// ErrRangeTooLarge is returned when the range holds more than Max commits (422).
type ErrRangeTooLarge struct{ Max int }

func (e ErrRangeTooLarge) Error() string {
	return fmt.Sprintf("changelog range holds more than %d commits", e.Max)
}

// Changelog returns the release notes the platform generates for the change requests merged between from and to.
// A caller without change-request read access gets util.ErrNotExist before any parameter check (RD-17, RD-26).
func Changelog(ctx context.Context, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, from, to string) (string, error) {
	return changelog(ctx, perm, repo, gitRepo, from, to, maxChangelogCommits)
}

func changelog(ctx context.Context, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, from, to string, limit int) (string, error) {
	if !slithub_pullview.MayReadPulls(perm) {
		return "", util.ErrNotExist
	}
	if from == "" || to == "" {
		return "", ErrMissingRefs{}
	}
	resolve := func(ref string) (*git.Commit, error) {
		if strings.HasPrefix(ref, "-") || strings.ContainsFunc(ref, unicode.IsControl) { // SEC-31: a ref never reaches git as an option or injects a line into the cat-file batch stdin
			return nil, util.ErrNotExist
		}
		c, err := gitRepo.GetCommit(ctx, ref)
		if err != nil {
			return nil, util.ErrNotExist
		}
		return c, nil
	}
	fromCommit, err := resolve(from)
	if err != nil {
		return "", err
	}
	toCommit, err := resolve(to)
	if err != nil {
		return "", err
	}
	commits, err := gitRepo.CommitsBetween(ctx, toCommit.ID.RefName(), fromCommit.ID.RefName(), limit+1)
	if err != nil {
		return "", fmt.Errorf("CommitsBetween: %w", err)
	}
	if len(commits) > limit {
		return "", ErrRangeTooLarge{Max: limit}
	}
	return release_service.GenerateReleaseNotes(ctx, repo, gitRepo, release_service.GenerateReleaseNotesOptions{TagName: to, TagTarget: to, PreviousTag: from})
}
