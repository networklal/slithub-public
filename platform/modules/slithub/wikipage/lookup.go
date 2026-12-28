// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"context"
	"net/url"
	"path"
	"slices"
	"strings"

	"gitea.dev/modules/git"
)

// Page is one wiki page of a commit.
type Page struct {
	GitPath     string
	WebPath     string
	DisplayPath string
}

// candidates returns the files a web path may name, best first. View, edit, rename and delete share it.
func candidates(webPath string) []string {
	gitPath := gitPathOf(webPath)
	if strings.HasSuffix(webPath, ".md") {
		return []string{gitPath}
	}
	base := strings.TrimSuffix(gitPath, ".md")
	segments := strings.Split(base, "/")
	unescaped := true
	for i, s := range segments {
		u, err := url.QueryUnescape(s)
		if err != nil || strings.Contains(u, "/") {
			unescaped = false
			break
		}
		segments[i] = u
	}
	var out []string
	add := func(p string) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, ext := range PageExts() {
		add(base + ext)
		add(webPath + ext)
		if unescaped {
			add(strings.Join(segments, "/") + ext)
		}
	}
	return out
}

// fileAt returns the regular file at gitPath, or nil.
func fileAt(ctx context.Context, gitRepo *git.Repository, commit *git.Commit, gitPath string) (*git.TreeEntry, error) {
	entry, err := commit.GetTreeEntryByPath(ctx, gitRepo, gitPath)
	if git.IsErrNotExist(err) {
		return nil, nil //nolint:nilnil // absent is no error
	} else if err != nil {
		return nil, err
	}
	if !entry.IsRegular() && !entry.IsExecutable() {
		return nil, nil //nolint:nilnil // only files are pages
	}
	return entry, nil
}

// FindPage returns the page file of a web path and the path of the file found, or nil when there is none.
func FindPage(ctx context.Context, gitRepo *git.Repository, commit *git.Commit, webPath string) (*git.TreeEntry, string, error) {
	for _, p := range candidates(webPath) {
		entry, err := fileAt(ctx, gitRepo, commit, p)
		if err != nil {
			return nil, "", err
		}
		if entry != nil {
			return entry, p, nil
		}
	}
	return nil, "", nil
}

// FindInIndex is FindPage on the head of a branch.
func FindInIndex(ctx context.Context, gitRepo *git.Repository, branch, webPath string) (bool, string, error) {
	commit, err := gitRepo.GetBranchCommit(ctx, branch)
	if git.IsErrNotExist(err) {
		return false, "", nil
	} else if err != nil {
		return false, "", err
	}
	entry, p, err := FindPage(ctx, gitRepo, commit, webPath)
	return entry != nil, p, err
}

// PagePathOf returns the web path of a page file.
func PagePathOf(gitPath string) (string, bool) { return webPathOf(gitPath) }

// ListAllPages returns the pages of every directory in tree order, the root sidebar and footer included.
// One page per name (RW-3); a file whose name has no web path is left out.
func ListAllPages(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) ([]Page, error) {
	entries, err := commit.Tree().ListEntriesRecursiveFast(ctx, gitRepo)
	if err != nil {
		return nil, err
	}
	exts := PageExts()
	var pages []Page
	var ranks []int
	byName := map[string]int{}
	for _, entry := range entries {
		p := entry.Name()
		if (!entry.IsRegular() && !entry.IsExecutable()) || strings.HasPrefix(p, "uploads/") || strings.HasPrefix(p, ".slithub/") {
			continue
		}
		rank := slices.Index(exts, path.Ext(p))
		if rank < 0 {
			continue
		}
		webPath, ok := webPathOf(p)
		if !ok {
			continue
		}
		page := Page{GitPath: p, WebPath: webPath, DisplayPath: DisplayPath(webPath)}
		if i, seen := byName[webPath]; !seen {
			byName[webPath] = len(pages)
			pages, ranks = append(pages, page), append(ranks, rank)
		} else if rank < ranks[i] {
			pages[i], ranks[i] = page, rank
		}
	}
	return pages, nil
}

// ListPages is ListAllPages without the root sidebar and footer.
func ListPages(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) ([]Page, error) {
	pages, err := ListAllPages(ctx, gitRepo, commit)
	return slices.DeleteFunc(pages, func(p Page) bool { return p.WebPath == "_Sidebar" || p.WebPath == "_Footer" }), err
}
