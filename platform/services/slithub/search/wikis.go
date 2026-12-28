// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/wikipage"
)

// wikis greps the wiki's default branch and keeps the hits in page files only (SA-10).
func wikis(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	repo := r.Scope.Repo
	gitRepo, commit, err := openBranch(ctx, repo.WikiStorageRepo(), repo.DefaultWikiBranch, false)
	if err != nil || commit == nil {
		return out, err
	}
	defer gitRepo.Close()
	pages, err := wikipage.ListPages(ctx, gitRepo, commit)
	if err != nil {
		return out, err
	}
	byPath := map[string]wikipage.Page{}
	paths := make([]string, 0, len(pages))
	for _, p := range pages {
		byPath[p.GitPath] = p
		paths = append(paths, ":(literal)"+p.GitPath)
	}
	if len(paths) == 0 {
		return out, nil
	}
	// the pathspecs keep non-page files out of the result bound; a very long list searches the whole tree
	if len(paths) > 500 {
		paths = nil
	}
	found, err := git.GrepSearch(ctx, gitRepo, r.Text, git.GrepOptions{RefName: commit.ID.String(), MaxResultLimit: maxGrepResults, PathspecList: paths})
	if err != nil {
		return out, err
	}
	found = slices.DeleteFunc(found, func(f *git.GrepResult) bool { _, ok := byPath[f.Filename]; return !ok })
	slices.SortFunc(found, func(a, b *git.GrepResult) int {
		return strings.Compare(byPath[a.Filename].DisplayPath, byPath[b.Filename].DisplayPath)
	})
	out.total = int64(len(found))
	for _, f := range pageOf(found, page) {
		p := byPath[f.Filename]
		item := Item{Title: p.DisplayPath, URL: repo.Link() + "/wiki/" + p.WebPath}
		for _, line := range f.LineCodes[:min(len(f.LineCodes), maxItemLines)] {
			item.Lines = append(item.Lines, snippet(line))
		}
		out.items = append(out.items, item)
	}
	return out, nil
}
