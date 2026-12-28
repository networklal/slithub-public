// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"html"
	"html/template"
	"regexp"
	"slices"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/analyze"
	"gitea.dev/modules/git"
	code_indexer "gitea.dev/modules/indexer/code"
	"gitea.dev/modules/indexer/code/gitgrep"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
)

// searchCode is a variable so that a test can count the calls.
var searchCode = code_indexer.PerformSearch

var tags = regexp.MustCompile("<[^>]*>")

// plain is the text of one highlighted line of the indexer.
func plain(h template.HTML) string { return html.UnescapeString(tags.ReplaceAllString(string(h), "")) }

func fileURL(repo *repo_model.Repository, commitID, path string) string {
	return repo.Link() + "/src/commit/" + util.PathEscapeSegments(commitID) + "/" + util.PathEscapeSegments(path)
}

func code(ctx context.Context, r *Request, page int) (result, error) {
	if r.Scope.Kind == Repo && !setting.Indexer.RepoIndexerEnabled {
		return grepCode(ctx, r, page)
	}
	var out result
	ids, err := repoIDs(ctx, RepoCond(r.Scope, r.Doer, unit.TypeCode))
	if err != nil || len(ids) == 0 { // SA-34
		return out, err
	}
	total, found, langs, err := searchCode(ctx, &code_indexer.SearchOptions{
		RepoIDs:   ids,
		Keyword:   r.Text,
		Language:  r.Language,
		Paginator: &db.ListOptions{Page: page, PageSize: pageSize()},
	})
	if err != nil {
		if code_indexer.IsAvailable(ctx) {
			return out, err
		}
		return result{refused: true, notices: []Notice{{NoticeCodeDownline, 0}}}, nil
	}
	out.total = total
	for _, l := range langs {
		out.languages = append(out.languages, Language{Name: l.Language, Count: int64(l.Count)})
	}
	out.languages = topLanguages(out.languages)
	var repoIDsFound []int64
	for _, f := range found {
		repoIDsFound = append(repoIDsFound, f.RepoID)
	}
	repos, err := repo_model.GetRepositoriesMapByIDs(ctx, repoIDsFound)
	if err != nil {
		return out, err
	}
	for _, f := range found {
		repo, ok := repos[f.RepoID]
		if !ok || !slices.Contains(ids, f.RepoID) {
			continue
		}
		item := Item{Title: f.Filename, URL: fileURL(repo, f.CommitID, f.Filename)}
		if r.Scope.Kind != Repo {
			item.Meta = repo.OwnerName + "/" + repo.Name
		}
		for _, line := range f.Lines[:min(len(f.Lines), maxItemLines)] {
			item.Lines = append(item.Lines, snippet(plain(line.FormattedContent)))
		}
		out.items = append(out.items, item)
	}
	return out, nil
}

// grepCode searches the default branch of one repository without the indexer.
func grepCode(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	repo := r.Scope.Repo
	gitRepo, commit, err := openBranch(ctx, repo.CodeStorageRepo(), repo.DefaultBranch, repo.IsEmpty)
	if err != nil || commit == nil {
		return out, err
	}
	defer gitRepo.Close()
	found, err := git.GrepSearch(ctx, gitRepo, r.Text, git.GrepOptions{
		RefName:        commit.ID.String(),
		MaxResultLimit: maxGrepResults,
		PathspecList:   gitgrep.Pathspecs(),
	})
	if err != nil {
		return out, err
	}
	counts := map[string]int64{}
	kept := found[:0]
	for _, f := range found {
		lang := analyze.GetCodeLanguage(f.Filename, nil)
		if lang != "" {
			counts[lang]++
		}
		if r.Language == "" || lang == r.Language {
			kept = append(kept, f)
		}
	}
	for name, n := range counts {
		out.languages = append(out.languages, Language{name, n})
	}
	out.languages = topLanguages(out.languages)
	out.total = int64(len(kept))
	for _, f := range pageOf(kept, page) {
		item := Item{Title: f.Filename, URL: fileURL(repo, commit.ID.String(), f.Filename)}
		for _, line := range f.LineCodes[:min(len(f.LineCodes), maxItemLines)] {
			item.Lines = append(item.Lines, snippet(line))
		}
		out.items = append(out.items, item)
	}
	return out, nil
}
