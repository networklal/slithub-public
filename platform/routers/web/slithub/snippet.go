// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	snippet_model "gitea.dev/models/slithub/snippet"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_snippet "gitea.dev/services/slithub/snippet"
	"gitea.dev/services/slithub/ssoenforce"
)

const (
	tplSnippetList    templates.TplName = "slithub/snippet/list"
	tplSnippetNew     templates.TplName = "slithub/snippet/new"
	tplSnippetView    templates.TplName = "slithub/snippet/view"
	tplSnippetHistory templates.TplName = "slithub/snippet/history"
	tplSnippetCommit  templates.TplName = "slithub/snippet/commit"
)

// snippetError answers a service error: not-found pages for ErrNotFound, else a server error (which also maps the
// content creation limit to 429).
func snippetError(ctx *context.Context, msg string, err error) {
	if errors.Is(err, slithub_snippet.ErrNotFound) {
		ctx.NotFound(nil)
		return
	}
	ctx.ServerError(msg, err)
}

func snippetData(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.snippet.title")
	ctx.Data["PageIsSnippets"] = true
}

// SnippetSSO applies SSO enforcement to the snippet pages, as repository pages do (BR-IAM-03-007): a snippet's
// content is repository content. Owners are individual users, so the doer's ID stands for any of them.
func SnippetSSO(ctx *context.Context) {
	if r := ssoenforce.Refuse(ctx, ssoenforce.Request{Data: ctx.Data, Session: ctx.Session, Doer: ctx.Doer, OwnerID: ctx.Doer.ID, Path: ctx.Req.URL.Path}); r != nil {
		ctx.Data["SlithubSSORefusal"] = r
		ctx.HTML(r.Code, "slithub/sso/refused")
	}
}

// SnippetList is the discovery list (GET /-/snippets, D4).
func SnippetList(ctx *context.Context) {
	snippetData(ctx)
	page := max(ctx.FormInt("page"), 1)
	size := setting.UI.ExplorePagingNum
	list, total, err := snippet_model.ListDiscoverable(ctx, ctx.Doer, page, size)
	if err != nil {
		ctx.ServerError("ListDiscoverable", err)
		return
	}
	ids := make([]int64, len(list))
	for i, s := range list {
		ids[i] = s.OwnerID
	}
	users, err := user_model.GetPossibleUserByIDs(ctx, ids)
	if err != nil {
		ctx.ServerError("GetPossibleUserByIDs", err)
		return
	}
	owners := make(map[int64]*user_model.User, len(users))
	for _, u := range users {
		owners[u.ID] = u
	}
	ctx.Data["Snippets"] = list
	ctx.Data["Owners"] = owners
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(size).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplSnippetList)
}

func renderSnippetNew(ctx *context.Context, status int, level string) {
	snippetData(ctx)
	ctx.Data["Levels"] = slithub_snippet.AllowedLevels(ctx.Doer)
	ctx.Data["Level"] = level
	ctx.Data["Restricted"] = len(slithub_snippet.AllowedLevels(ctx.Doer)) < len(snippet_model.Levels)
	ctx.HTML(status, tplSnippetNew)
}

// SnippetNew shows the new-snippet form.
func SnippetNew(ctx *context.Context) {
	renderSnippetNew(ctx, http.StatusOK, slithub_snippet.EffectiveDefault(ctx.Doer))
}

// SnippetCreate creates a snippet from the form.
func SnippetCreate(ctx *context.Context) {
	opts := slithub_snippet.CreateOptions{
		Title:       ctx.FormString("title"),
		Description: ctx.FormString("description"),
		FileName:    ctx.FormString("file_name"),
		Content:     strings.ReplaceAll(ctx.FormString("content"), "\r\n", "\n"), // browsers send CRLF
	}
	if v, ok := ctx.Req.Form["visibility"]; ok {
		opts.Visibility = &v[0]
	}
	s, err := slithub_snippet.Create(ctx, ctx.Doer, opts)
	if refused, ok := errors.AsType[*slithub_snippet.Refused](err); ok {
		level := slithub_snippet.EffectiveDefault(ctx.Doer)
		if opts.Visibility != nil && slices.Contains(slithub_snippet.AllowedLevels(ctx.Doer), *opts.Visibility) {
			level = *opts.Visibility
		}
		ctx.Data["SnippetError"] = refused.Text
		ctx.Data["Form"] = opts
		renderSnippetNew(ctx, refused.Status, level)
		return
	} else if err != nil {
		ctx.ServerError("snippet.Create", err)
		return
	}
	ctx.Redirect(s.URLPath())
}

// loadSnippet returns the snippet of the slug when the doer may read it; otherwise it has answered.
func loadSnippet(ctx *context.Context, slug string) (*snippet_model.Snippet, *user_model.User) {
	s, owner, err := slithub_snippet.Get(ctx, ctx.Doer, slug)
	if err != nil {
		snippetError(ctx, "snippet.Get", err)
		return nil, nil
	}
	snippetData(ctx)
	ctx.Data["Snippet"] = s
	ctx.Data["Owner"] = owner
	return s, owner
}

func renderSnippet(ctx *context.Context, status int, s *snippet_model.Snippet) {
	files, more, capped, err := slithub_snippet.Files(ctx, ctx.Doer, s)
	if err != nil {
		snippetError(ctx, "snippet.Files", err)
		return
	}
	ctx.Data["Title"] = s.Title
	ctx.Data["Files"] = files
	ctx.Data["More"] = more
	ctx.Data["Capped"] = capped
	ctx.Data["CloneURL"] = setting.AppURL + "-/snippets/" + s.Slug + ".git"
	findings, total, err := slithub_snippet.ListFindings(ctx, ctx.Doer, s)
	if err != nil {
		ctx.ServerError("snippet.ListFindings", err)
		return
	}
	ctx.Data["SnippetFindings"] = findings
	ctx.Data["SnippetFindingsMore"] = total - int64(len(findings))
	if ctx.Doer.ID == s.OwnerID {
		ctx.Data["Targets"] = slithub_snippet.VisibilityTargets(ctx.Doer, s)
	}
	ctx.HTML(status, tplSnippetView)
}

// SnippetView shows a snippet; one .git suffix is stripped, so the clone URL opens the page (RS-33).
func SnippetView(ctx *context.Context) {
	s, _ := loadSnippet(ctx, strings.TrimSuffix(ctx.PathParam("slug"), ".git"))
	if s == nil {
		return
	}
	renderSnippet(ctx, http.StatusOK, s)
}

// SnippetHistory lists the commits of a snippet.
func SnippetHistory(ctx *context.Context) {
	s, _ := loadSnippet(ctx, ctx.PathParam("slug"))
	if s == nil {
		return
	}
	page := max(ctx.FormInt("page"), 1)
	commits, total, err := slithub_snippet.History(ctx, ctx.Doer, s, page)
	if err != nil {
		snippetError(ctx, "snippet.History", err)
		return
	}
	ctx.Data["Commits"] = commits
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(setting.Git.CommitsRangeSize).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplSnippetHistory)
}

// SnippetCommit shows the diff of one commit.
func SnippetCommit(ctx *context.Context) {
	s, _ := loadSnippet(ctx, ctx.PathParam("slug"))
	if s == nil {
		return
	}
	sha := ctx.PathParam("sha")
	diff, err := slithub_snippet.CommitDiff(ctx, ctx.Doer, s, sha)
	if err != nil {
		snippetError(ctx, "snippet.CommitDiff", err)
		return
	}
	ctx.Data["CommitID"] = sha
	ctx.Data["Diff"] = diff
	ctx.HTML(http.StatusOK, tplSnippetCommit)
}

// SnippetFork copies a snippet into the doer's account.
func SnippetFork(ctx *context.Context) {
	s, _ := loadSnippet(ctx, ctx.PathParam("slug"))
	if s == nil {
		return
	}
	fork, err := slithub_snippet.Fork(ctx, ctx.Doer, s)
	if err != nil {
		snippetError(ctx, "snippet.Fork", err)
		return
	}
	ctx.Redirect(fork.URLPath())
}

// SnippetVisibility changes the level of the doer's own snippet; anyone else gets not-found.
func SnippetVisibility(ctx *context.Context) {
	s, _ := loadSnippet(ctx, ctx.PathParam("slug"))
	if s == nil {
		return
	}
	err := slithub_snippet.ChangeVisibility(ctx, ctx.Doer, s, ctx.FormString("visibility"))
	if refused, ok := errors.AsType[*slithub_snippet.Refused](err); ok && refused.Status != http.StatusNotFound {
		ctx.Data["SnippetError"] = refused.Text
		renderSnippet(ctx, refused.Status, s)
		return
	} else if err != nil {
		snippetError(ctx, "snippet.ChangeVisibility", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.snippet.visibility_changed"))
	ctx.Redirect(s.URLPath())
}
