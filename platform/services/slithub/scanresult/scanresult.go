// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package scanresult imports code scanner results (SARIF) for commits and shows them to the roles that may see
// them (contract W18-CR02c; BR-CR-02-019, BR-CR-02-001, BR-IAM-04-003).
package scanresult

import (
	"context"
	"fmt"
	"slices"

	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/scanfinding"
	slithub_secalert_model "gitea.dev/models/slithub/secalert"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/gitdiff"
)

// maxInlinePerLine bounds the findings drawn on one diff line: a page bound no operator sets (A-50).
const maxInlinePerLine = 20

// Imported is the outcome of one import.
type Imported struct{ Findings, Skipped int }

func intLimit(key string) int {
	return int(registry.Int(key, registry.Scope{Kind: registry.ScopeInstance}))
}

// MaxFileMiB is the largest file one import accepts.
func MaxFileMiB() int { return intLimit(registry.KeyScanMaxSARIFMB) }

// Import stores the results of a SARIF file for a commit; they replace the earlier ones of the same tools.
func Import(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string, body []byte) (*Imported, error) {
	if doer == nil || !perm.CanWrite(unit.TypeCode) {
		return nil, util.ErrorWrap(util.ErrPermissionDenied, "code write permission is required")
	}
	if err := requireCommit(ctx, repo, sha); err != nil {
		return nil, err
	}
	tools, findings, skipped, err := parse(body)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		f.RepoID, f.CommitSHA = repo.ID, sha
	}
	err = globallock.LockAndDo(ctx, fmt.Sprintf("slithub_scan_%d_%s", repo.ID, sha), func(ctx context.Context) error {
		return db.WithTx(ctx, func(ctx context.Context) error {
			counts, err := model.CountByTool(ctx, repo.ID, sha)
			if err != nil {
				return err
			}
			total := int64(len(findings))
			for tool, n := range counts {
				if !slices.Contains(tools, tool) {
					total += n
				}
			}
			if limit := intLimit(registry.KeyScanMaxResults); total > int64(limit) {
				return util.ErrorWrap(util.ErrUnprocessableContent, "results: rule max_results: more than scan.max_results (%d) findings for one commit", limit)
			}
			if err := model.DeleteTools(ctx, repo.ID, sha, tools); err != nil {
				return err
			}
			return model.Insert(ctx, findings)
		})
	})
	if err != nil {
		return nil, err
	}
	return &Imported{Findings: len(findings), Skipped: skipped}, nil
}

// requireCommit accepts only the full ID of a commit of the repository.
func requireCommit(ctx context.Context, repo *repo_model.Repository, sha string) error {
	notFound := util.ErrorWrap(util.ErrNotExist, "commit not found: the full commit ID of this repository is required")
	format := git.ObjectFormatFromName(repo.ObjectFormatName)
	if len(sha) != format.FullLength() || !git.IsStringValidObjectID(format, sha) {
		return notFound
	}
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, repo)
	if err != nil {
		return err
	}
	defer closer.Close()
	commit, err := gitRepo.GetCommit(ctx, sha)
	if git.IsErrNotExist(err) {
		return notFound
	} else if err != nil {
		return err
	}
	if commit.ID.String() != sha { // an annotated tag object resolves to its commit
		return notFound
	}
	return nil
}

// mayView is the audience of secret alerts at level Own or above (RS-1): never a reader, anonymous or auditor.
func mayView(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission) (bool, error) {
	level, err := slithub_secalert_model.ViewLevel(ctx, repo, doer, perm)
	return level > slithub_secalert_model.LevelNone, err
}

func requireView(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string) error {
	ok, err := mayView(ctx, doer, repo, perm)
	if err != nil {
		return err
	}
	if !ok || sha == "" {
		return util.ErrNotExist
	}
	return nil
}

// Count is the number of findings of a commit that doer may see; 0 on an error, which is logged.
func Count(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string) int64 {
	if sha == "" {
		return 0
	}
	n, err := model.Count(ctx, repo.ID, sha)
	if err == nil && n > 0 {
		var ok bool
		if ok, err = mayView(ctx, doer, repo, perm); !ok {
			n = 0
		}
	}
	if err != nil {
		log.Error("scanresult.Count: %v", err)
		return 0
	}
	return n
}

// List returns one page of the findings of a commit and their total, or util.ErrNotExist.
func List(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string, opts db.ListOptions) ([]*model.Finding, int64, error) {
	if err := requireView(ctx, doer, repo, perm, sha); err != nil {
		return nil, 0, err
	}
	total, err := model.Count(ctx, repo.ID, sha)
	if err != nil {
		return nil, 0, err
	} else if total == 0 {
		return nil, 0, util.ErrNotExist
	}
	list, err := model.Find(ctx, repo.ID, sha, opts)
	return list, total, err
}

// Get returns one finding of a commit, or util.ErrNotExist.
func Get(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string, id int64) (*model.Finding, error) {
	if err := requireView(ctx, doer, repo, perm, sha); err != nil {
		return nil, err
	}
	return model.Get(ctx, repo.ID, sha, id)
}

// LineFindings are the findings drawn under one diff line; More counts those above the bound.
type LineFindings struct {
	Findings []*model.Finding
	More     int
}

// Annotations places findings on the lines of a diff.
type Annotations map[*gitdiff.DiffLine]*LineFindings

// Inline places each finding of the head commit on the first added line of its range. A finding without such a
// line gets no place. It returns nil when there is nothing to show to doer; the rows load only for a viewer.
func Inline(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, perm access_model.Permission, sha string, diff *gitdiff.Diff) (Annotations, error) {
	if Count(ctx, doer, repo, perm, sha) == 0 {
		return nil, nil
	}
	paths := make([]string, 0, len(diff.Files))
	for _, file := range diff.Files {
		paths = append(paths, file.Name)
	}
	findings, err := model.FindByPaths(ctx, repo.ID, sha, paths)
	if err != nil || len(findings) == 0 {
		return nil, err
	}
	return place(findings, diff), nil
}

func place(findings []*model.Finding, diff *gitdiff.Diff) Annotations {
	byPath := map[string][]*model.Finding{}
	for _, f := range findings {
		byPath[f.Path] = append(byPath[f.Path], f)
	}
	res := Annotations{}
	for _, file := range diff.Files {
		pending := byPath[file.Name]
		for _, section := range file.Sections {
			for _, line := range section.Lines {
				if len(pending) == 0 || line.Type != gitdiff.DiffLineAdd {
					continue
				}
				pending = slices.DeleteFunc(pending, func(f *model.Finding) bool {
					if f.StartLine > line.RightIdx || line.RightIdx > f.EndLine {
						return false
					}
					lf := res[line]
					if lf == nil {
						lf = &LineFindings{}
						res[line] = lf
					}
					if len(lf.Findings) < maxInlinePerLine {
						lf.Findings = append(lf.Findings, f)
					} else {
						lf.More++
					}
					return true
				})
			}
		}
		byPath[file.Name] = pending // DeleteFunc clears the tail of the old slice; a second entry of this path reads this one
	}
	return res
}
