// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-COLLAB-03-005

import (
	"errors"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"gitea.dev/modules/base"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/routers/common"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	repo_service "gitea.dev/services/repository"
	slithub_wiki "gitea.dev/services/slithub/wiki"
	wiki_service "gitea.dev/services/wiki"
)

// This file is wiring between the upstream wiki handlers and services/slithub/wiki.

// wikiOtherAddress is the address a missing page view answers with: the other spelling of a slash.
func wikiOtherAddress(ctx *context.Context, gitRepo *git.Repository, commit *git.Commit, pageName wiki_service.WebPath) (string, bool) {
	other := wikipage.OtherSpelling(string(pageName))
	if other == string(pageName) {
		return "", false
	}
	entry, gitPath, err := wikipage.FindPage(ctx, gitRepo, commit, other)
	if err != nil || entry == nil {
		return "", false
	}
	return wikipage.PagePathOf(gitPath)
}

// wikiListTimeBudget bounds the last-commit lookups of one page list: whoever pushes to the wiki sets the number
// of directories (SEC-05). A page without a time shows "-". A variable only so that a Go test can set it.
var wikiListTimeBudget = time.Second

// wikiPageList is the page list of every directory, with each directory's last commits read once.
func wikiPageList(ctx *context.Context, gitRepo *git.Repository, commit *git.Commit) ([]PageMeta, error) {
	found, err := wikipage.ListAllPages(ctx, gitRepo, commit)
	if err != nil {
		return nil, err
	}
	updated := map[string]timeutil.TimeStamp{}
	done := map[string]bool{}
	deadline := time.Now().Add(wikiListTimeBudget)
	for _, page := range found {
		dir := ""
		if i := strings.LastIndexByte(page.GitPath, '/'); i >= 0 {
			dir = page.GitPath[:i]
		}
		if done[dir] {
			continue
		}
		done[dir] = true
		left := time.Until(deadline)
		if left <= 0 {
			break // GetCommitsInfo reads 0 as no limit
		}
		tree, err := commit.SubTree(ctx, gitRepo, dir)
		if err != nil {
			return nil, err
		}
		entries, err := tree.ListEntries(ctx, gitRepo)
		if err != nil {
			return nil, err
		}
		infos, _, err := entries.GetCommitsInfo(ctx, left, ctx.Repo.RepoLink, gitRepo, commit, dir)
		if err != nil {
			return nil, err
		}
		for _, info := range infos {
			if info.Commit != nil {
				updated[strings.TrimPrefix(dir+"/"+info.Entry.Name(), "/")] = timeutil.TimeStamp(info.Commit.Committer.When.Unix())
			}
		}
	}
	pages := make([]PageMeta, 0, len(found))
	for _, page := range found {
		pages = append(pages, PageMeta{Name: page.DisplayPath, SubURL: page.WebPath, GitEntryName: page.GitPath, UpdatedUnix: updated[page.GitPath]})
	}
	slices.SortStableFunc(pages, func(a, b PageMeta) int { return base.NaturalSortCompare(a.GitEntryName, b.GitEntryName) })
	return pages, nil
}

// wikiRawUpload serves a path under uploads/ literally, so that any attachment name is found (RW-24).
func wikiRawUpload(ctx *context.Context, gitRepo *git.Repository, commit *git.Commit) bool {
	p, err := url.PathUnescape(ctx.PathParamRaw("*"))
	if err != nil {
		return false
	}
	p = util.PathJoinRelX(p)
	if first, _, _ := strings.Cut(p, "/"); first != "uploads" || commit == nil {
		return false
	}
	entry, err := commit.GetTreeEntryByPath(ctx, gitRepo, p)
	switch {
	case git.IsErrNotExist(err) || err == nil && (entry.IsDir() || entry.IsSubModule()):
		ctx.NotFound(nil)
	case err != nil:
		ctx.ServerError("GetTreeEntryByPath", err)
	default:
		if err := common.ServeBlob(ctx.Base, ctx.Repo.Repository, ctx.Repo.TreePath, entry.Blob(gitRepo), nil); err != nil {
			ctx.ServerError("ServeBlob", err)
		}
	}
	return true
}

// setWikiFormats fills the format select and the attachment switch of the page form.
func setWikiFormats(ctx *context.Context, ext string) {
	formats := wikipage.WebFormats()
	current := wikipage.FormatOfExt(ext)
	if wikipage.ExtOfFormat(current.Name) == "" {
		formats = append(formats, current) // a page in a non-web format keeps it
	}
	ctx.Data["SlithubWikiFormats"] = formats
	ctx.Data["SlithubWikiFormat"] = current.Name
	ctx.Data["SlithubWikiAttachmentsEnabled"] = setting.Attachment.Enabled
}

// prepareWikiTemplates lists the pages under templates/ and prefills the chosen one (RW-7).
func prepareWikiTemplates(ctx *context.Context) {
	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		return
	}
	gitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		if !git.IsErrNotExist(err) {
			ctx.ServerError("findWikiRepoCommit", err)
		}
		return
	}
	pages, err := wikipage.ListPages(ctx, gitRepo, commit)
	if err != nil {
		ctx.ServerError("ListPages", err)
		return
	}
	chosen := wikipage.RequestWebPath(ctx.FormString("template"))
	var templates []PageMeta
	for _, page := range pages {
		if !strings.HasPrefix(page.GitPath, "templates/") {
			continue
		}
		name := strings.TrimPrefix(page.DisplayPath, "templates/")
		templates = append(templates, PageMeta{Name: name, SubURL: page.WebPath})
	}
	ctx.Data["SlithubWikiTemplates"] = templates
	if !strings.HasPrefix(chosen, "templates/") {
		return
	}
	entry, gitPath, err := wikipage.FindPage(ctx, gitRepo, commit, chosen)
	if err != nil || entry == nil || !strings.HasPrefix(gitPath, "templates/") {
		return
	}
	content := wikiContentsByEntry(ctx, gitRepo, entry)
	if ctx.Written() {
		return
	}
	setWikiFormats(ctx, path.Ext(gitPath))
	ctx.Data["SlithubWikiTemplateContent"] = string(content)
}

// saveWikiPage runs a web save and answers its refusals; it reports whether the page was saved.
func saveWikiPage(ctx *context.Context, form *forms.WikiEditForm, opts slithub_wiki.SaveOptions) bool {
	opts.Content, opts.Message = form.Content, form.Message
	opts.Format = ctx.FormString("format")
	if ctx.Req.MultipartForm != nil {
		for _, file := range ctx.Req.MultipartForm.File["attachments"] {
			opts.Attachments = append(opts.Attachments, slithub_wiki.Upload{
				Name: file.Filename,
				Size: file.Size,
				Open: func() (io.ReadCloser, error) { return file.Open() },
			})
		}
	}
	err := slithub_wiki.SavePage(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	var attachment slithub_wiki.ErrAttachment
	switch {
	case err == nil:
		return true
	case errors.Is(err, slithub_wiki.ErrNotFound):
		ctx.NotFound(nil)
	case errors.Is(err, slithub_wiki.ErrFormat):
		ctx.JSONError(ctx.Locale.TrString("slithub.wiki.format_rule"))
	case errors.As(err, &attachment):
		key := "slithub.wiki.attachment_" + attachment.Rule
		switch attachment.Rule {
		case "enabled":
			ctx.JSONError(ctx.Locale.TrString(key))
		case "max_files":
			ctx.JSONError(ctx.Locale.TrString(key, attachment.Limit))
		case "max_size":
			ctx.JSONError(ctx.Locale.TrString(key, attachment.Name, attachment.Limit))
		default:
			ctx.JSONError(ctx.Locale.TrString(key, attachment.Name))
		}
	default:
		wikiHandleEditError(ctx, wiki_service.WebPath(form.Title), err)
	}
	return false
}
