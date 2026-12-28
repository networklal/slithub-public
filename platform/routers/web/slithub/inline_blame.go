// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-REPO-02-010

import (
	"errors"
	"html/template"
	"strings"
	"time"

	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_history "gitea.dev/services/slithub/history"
)

// Cell is the inline blame cell of one source line; Start marks the first row of a blame range.
type Cell struct {
	Start                   bool
	SHA, Short              string
	AuthorName, AuthorEmail string
	When                    time.Time
	Title                   string
}

// cells maps blame ranges to n source lines; lines without blame get an empty cell.
func cells(ranges []*api.SlithubBlameRange, n int) []Cell {
	out := make([]Cell, n)
	for _, r := range ranges {
		subject, _, _ := strings.Cut(r.Message, "\n")
		c := Cell{
			SHA: r.SHA, Short: r.SHA[:min(len(r.SHA), 10)], AuthorName: r.AuthorName, AuthorEmail: r.AuthorEmail,
			Title: r.AuthorName + " · " + slithub_history.TruncateUTF8(strings.TrimSpace(subject), slithub_history.MaxBlameMessageBytes),
		}
		c.When, _ = time.Parse(time.RFC3339, r.AuthoredDate) // an unreadable date stays zero and is not shown
		for i := max(r.StartLine-1, 0); i < min(r.StartLine-1+r.Lines, n); i++ {
			out[i] = c
			out[i].Start = i == r.StartLine-1
		}
	}
	return out
}

// InlineBlame prepares the blame column of the file view when ?blame=1 (BR-REPO-02-010). Blame checks code read.
func InlineBlame(ctx *context.Context, entry *git.TreeEntry) {
	if ctx.Written() || ctx.Data["IsDisplayingSource"] != true || ctx.Data["IsLFSFile"] == true {
		return
	}
	ctx.Data["SlithubInlineBlameOffered"] = true
	lines, _ := ctx.Data["FileContent"].([]template.HTML)
	if ctx.FormString("blame") != "1" || ctx.Repo.GitRepo == nil || ctx.Repo.Commit == nil {
		return
	}
	ctx.Data["SlithubInlineBlameOn"] = true
	res, err := slithub_history.Blame(ctx, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.Repo.Commit,
		git.ObjectFormatFromName(ctx.Repo.Repository.ObjectFormatName), entry, ctx.Repo.TreePath)
	if err != nil {
		if !errors.Is(err, slithub_history.ErrNotText) && !errors.Is(err, slithub_history.ErrTooLarge) && !errors.Is(err, slithub_history.ErrTooManyLines) &&
			!errors.Is(err, slithub_history.ErrBlameTimeout) && !errors.Is(err, util.ErrNotExist) {
			log.Error("InlineBlame %s: %v", ctx.Repo.Repository.FullName(), err)
		}
		ctx.Data["SlithubInlineBlameNotice"] = true
		return
	}
	ctx.Data["SlithubInlineBlame"] = cells(res.Ranges, len(lines))
}
