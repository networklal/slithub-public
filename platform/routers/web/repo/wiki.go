// Copyright 2015 The Gogs Authors. All rights reserved.
// Copyright 2018 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"bytes"
	gocontext "context"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"gitea.dev/models/renderhelper"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/charset"
	"gitea.dev/modules/git"
	"gitea.dev/modules/htmlutil"
	"gitea.dev/modules/log"
	"gitea.dev/modules/markup"
	"gitea.dev/modules/markup/markdown"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/wikipage" // slithub: BR-COLLAB-03-005
	"gitea.dev/modules/templates"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/routers/common"
	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-COLLAB-03-011
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	git_service "gitea.dev/services/git"
	notify_service "gitea.dev/services/notify"
	repo_service "gitea.dev/services/repository"
	slithub_wiki "gitea.dev/services/slithub/wiki" // slithub: BR-COLLAB-03-005
	wiki_service "gitea.dev/services/wiki"
)

const (
	tplWikiStart    templates.TplName = "repo/wiki/start"
	tplWikiView     templates.TplName = "repo/wiki/view"
	tplWikiRevision templates.TplName = "repo/wiki/revision"
	tplWikiNew      templates.TplName = "repo/wiki/new"
	tplWikiPages    templates.TplName = "repo/wiki/pages"
)

// MustEnableWiki check if wiki is enabled, if external then redirect
func MustEnableWiki(ctx *context.Context) {
	if !ctx.Repo.Permission.CanRead(unit.TypeWiki) &&
		!ctx.Repo.Permission.CanRead(unit.TypeExternalWiki) {
		if log.IsTrace() {
			log.Trace("Permission Denied: User %-v cannot read %-v or %-v of repo %-v\n"+
				"User in repo has Permissions: %-+v",
				ctx.Doer,
				unit.TypeWiki,
				unit.TypeExternalWiki,
				ctx.Repo.Repository,
				ctx.Repo.Permission)
		}
		ctx.NotFound(nil)
		return
	}

	repoUnit, err := ctx.Repo.Repository.GetUnit(ctx, unit.TypeExternalWiki)
	if err == nil {
		ctx.Redirect(repoUnit.ExternalWikiConfig().ExternalWikiURL)
		return
	}
}

// PageMeta wiki page meta information
type PageMeta struct {
	Name         string
	SubURL       string
	GitEntryName string
	UpdatedUnix  timeutil.TimeStamp
}

// findEntryForFile finds the tree entry for a target filepath.
func findEntryForFile(ctx gocontext.Context, wikiRepo *git.Repository, commit *git.Commit, target string) (*git.TreeEntry, error) {
	entry, err := commit.GetTreeEntryByPath(ctx, wikiRepo, target)
	if err != nil && !git.IsErrNotExist(err) {
		return nil, err
	}
	if entry != nil {
		return entry, nil
	}

	// Then the unescaped, the shortest alternative
	var unescapedTarget string
	if unescapedTarget, err = url.QueryUnescape(target); err != nil {
		return nil, err
	}
	return commit.GetTreeEntryByPath(ctx, wikiRepo, unescapedTarget)
}

func findWikiRepoCommit(ctx *context.Context) (*git.Repository, *git.Commit, error) {
	wikiGitRepo, errGitRepo := git.RepositoryFromRequestContextOrOpen(ctx, ctx.Repo.Repository.WikiStorageRepo())
	if errGitRepo != nil {
		ctx.ServerError("OpenRepository", errGitRepo)
		return nil, nil, errGitRepo
	}

	commit, errCommit := wikiGitRepo.GetBranchCommit(ctx, ctx.Repo.Repository.DefaultWikiBranch)
	if git.IsErrNotExist(errCommit) {
		// if the default branch recorded in database is out of sync, then re-sync it
		gitRepoDefaultBranch, errBranch := git.GetDefaultBranch(ctx, ctx.Repo.Repository.WikiStorageRepo())
		if errBranch != nil {
			return wikiGitRepo, nil, errBranch
		}
		// update the default branch in the database
		errDb := repo_model.UpdateRepositoryColsNoAutoTime(ctx, &repo_model.Repository{ID: ctx.Repo.Repository.ID, DefaultWikiBranch: gitRepoDefaultBranch}, "default_wiki_branch")
		if errDb != nil {
			return wikiGitRepo, nil, errDb
		}
		ctx.Repo.Repository.DefaultWikiBranch = gitRepoDefaultBranch
		// retry to get the commit from the correct default branch
		commit, errCommit = wikiGitRepo.GetBranchCommit(ctx, ctx.Repo.Repository.DefaultWikiBranch)
	}
	if errCommit != nil {
		return wikiGitRepo, nil, errCommit
	}
	return wikiGitRepo, commit, nil
}

// wikiContentsByEntry returns the contents of the wiki page referenced by the
// given tree entry. Writes to ctx if an error occurs.
func wikiContentsByEntry(ctx *context.Context, wikiRepo *git.Repository, entry *git.TreeEntry) []byte {
	reader, err := entry.Blob(wikiRepo).DataAsync(ctx)
	if err != nil {
		ctx.ServerError("Blob.Data", err)
		return nil
	}
	defer reader.Close()
	content, err := util.ReadWithLimit(reader, 5*1024*1024) // 5MB should be enough for a wiki page
	if err != nil {
		ctx.ServerError("ReadAll", err)
		return nil
	}
	return content
}

// wikiEntryByName returns the entry of a wiki page, along with a boolean
// indicating whether the entry exists. Writes to ctx if an error occurs.
// The last return value indicates whether the file should be returned as a raw file
func wikiEntryByName(ctx *context.Context, wikiRepo *git.Repository, commit *git.Commit, wikiName wiki_service.WebPath) (*git.TreeEntry, string, bool, bool) {
	isRaw := false                                                                        // slithub: BR-COLLAB-03-006
	entry, gitFilename, err := wikipage.FindPage(ctx, wikiRepo, commit, string(wikiName)) // slithub: BR-COLLAB-03-006
	if err != nil {                                                                       // slithub: BR-COLLAB-03-006
		ctx.ServerError("FindPage", err) // slithub: BR-COLLAB-03-006
		return nil, "", false, false     // slithub: BR-COLLAB-03-006
	} // slithub: BR-COLLAB-03-006
	if entry == nil { // slithub: BR-COLLAB-03-006
		// check if the file without ".md" suffix exists // slithub: BR-COLLAB-03-006
		gitFilename = strings.TrimSuffix(wiki_service.WebPathToGitPath(wikiName), ".md") // slithub: BR-COLLAB-03-006
		entry, err = findEntryForFile(ctx, wikiRepo, commit, gitFilename)                // slithub: BR-COLLAB-03-006
		if err != nil && !git.IsErrNotExist(err) {                                       // slithub: BR-COLLAB-03-006
			ctx.ServerError("findEntryForFile", err) // slithub: BR-COLLAB-03-006
			return nil, "", false, false             // slithub: BR-COLLAB-03-006
		} // slithub: BR-COLLAB-03-006
		if entry != nil && (entry.IsDir() || entry.IsSubModule()) { // slithub: BR-COLLAB-03-006
			entry = nil // slithub: BR-COLLAB-03-006
		} // slithub: BR-COLLAB-03-006
		isRaw = true // slithub: BR-COLLAB-03-006
	} // slithub: BR-COLLAB-03-006
	if entry == nil {
		return nil, "", true, false
	}
	return entry, gitFilename, false, isRaw
}

// wikiContentsByName returns the contents of a wiki page, along with a boolean
// indicating whether the page exists. Writes to ctx if an error occurs.
func wikiContentsByName(ctx *context.Context, wikiRepo *git.Repository, commit *git.Commit, wikiName wiki_service.WebPath) ([]byte, *git.TreeEntry, string, bool) {
	entry, gitFilename, noEntry, _ := wikiEntryByName(ctx, wikiRepo, commit, wikiName)
	if entry == nil || (wikiName == "_Sidebar" || wikiName == "_Footer") && path.Ext(gitFilename) != ".md" { // slithub: BR-COLLAB-03-006
		return nil, nil, "", true
	}
	return wikiContentsByEntry(ctx, wikiRepo, entry), entry, gitFilename, noEntry
}

func renderViewPage(ctx *context.Context) (*git.Repository, *git.TreeEntry, string) { // slithub: BR-COLLAB-03-005
	wikiGitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		if !git.IsErrNotExist(err) {
			ctx.ServerError("GetBranchCommit", err)
		}
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	// get the wiki pages list.
	found, err := wikipage.ListPages(ctx, wikiGitRepo, commit) // slithub: BR-COLLAB-03-005
	if err != nil {                                            // slithub: BR-COLLAB-03-005
		ctx.ServerError("ListPages", err) // slithub: BR-COLLAB-03-005
		return nil, nil, ""               // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	pages := make([]PageMeta, 0, len(found)) // slithub: BR-COLLAB-03-005
	for _, page := range found {             // slithub: BR-COLLAB-03-005
		pages = append(pages, PageMeta{Name: page.DisplayPath, SubURL: page.WebPath, GitEntryName: page.GitPath}) // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	ctx.Data["Pages"] = pages

	// get requested page name
	pageName := wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))) // slithub: BR-COLLAB-03-005
	if len(pageName) == 0 {
		pageName = "Home"
	}

	displayName := wikipage.DisplayPath(string(pageName)) // slithub: BR-COLLAB-03-005
	ctx.Data["PageURL"] = wiki_service.WebPathToURLPath(pageName)
	ctx.Data["old_title"] = displayName
	ctx.Data["Title"] = displayName
	ctx.Data["title"] = displayName

	isSideBar := pageName == "_Sidebar"
	isFooter := pageName == "_Footer"

	// lookup filename in wiki - get gitTree entry , real filename
	entry, pageFilename, noEntry, isRaw := wikiEntryByName(ctx, wikiGitRepo, commit, pageName)
	if noEntry {
		if to, ok := wikiOtherAddress(ctx, wikiGitRepo, commit, pageName); ok { // slithub: BR-COLLAB-03-005
			ctx.Redirect(ctx.Repo.RepoLink + "/wiki/" + to) // slithub: BR-COLLAB-03-005
			return nil, nil, ""                             // slithub: BR-COLLAB-03-005
		} // slithub: BR-COLLAB-03-005
		if to, ok := wikipage.RedirectTarget(ctx, wikiGitRepo, commit, string(pageName)); ok { // slithub: BR-COLLAB-03-010
			ctx.Redirect(ctx.Repo.RepoLink + "/wiki/" + to) // slithub: BR-COLLAB-03-010
			return nil, nil, ""                             // slithub: BR-COLLAB-03-010
		} // slithub: BR-COLLAB-03-010
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki/?action=_pages")
	}
	if isRaw {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki/raw/" + string(pageName))
	}
	if entry == nil || ctx.Written() {
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	// get page content
	data := wikiContentsByEntry(ctx, wikiGitRepo, entry)
	if ctx.Written() {
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	rctx := renderhelper.NewRenderContextRepoWiki(ctx, ctx.Repo.Repository)

	renderFn := func(data []byte) (escaped *charset.EscapeStatus, output template.HTML, err error) {
		buf := &htmlutil.HTMLBuilder{}
		markupRd, markupWr := io.Pipe()
		defer markupWr.Close()
		done := make(chan struct{})
		go func() {
			escaped, _ = charset.EscapeControlReader(markupRd, buf, ctx.Locale, charset.EscapeOptionsForView())
			output = buf.HTMLString()
			buf.Reset()
			close(done)
		}()

		err = markdown.Render(rctx, bytes.NewReader(data), markupWr)
		_ = markupWr.CloseWithError(err)
		<-done
		return escaped, output, err
	}

	pageRender := renderFn                                                    // slithub: BR-COLLAB-03-006
	if renderer := slithub_wiki.PageRenderer(pageFilename); renderer != nil { // slithub: BR-COLLAB-03-006
		pageRender = func(data []byte) (*charset.EscapeStatus, template.HTML, error) { // slithub: BR-COLLAB-03-006
			var rendered bytes.Buffer                                                                                                                 // slithub: BR-COLLAB-03-006
			pageCtx := renderhelper.NewRenderContextRepoWiki(ctx, ctx.Repo.Repository).WithMarkupType(renderer.Name()).WithRelativePath(pageFilename) // slithub: BR-COLLAB-03-006
			if err := markup.RenderWithRenderer(pageCtx, renderer, bytes.NewReader(data), &rendered); err != nil {                                    // slithub: BR-COLLAB-03-006
				return nil, "", err // slithub: BR-COLLAB-03-006
			} // slithub: BR-COLLAB-03-006
			buf := &htmlutil.HTMLBuilder{}                                                                        // slithub: BR-COLLAB-03-006
			escaped, _ := charset.EscapeControlReader(&rendered, buf, ctx.Locale, charset.EscapeOptionsForView()) // slithub: BR-COLLAB-03-006
			return escaped, buf.HTMLString(), nil                                                                 // slithub: BR-COLLAB-03-006
		} // slithub: BR-COLLAB-03-006
	} // slithub: BR-COLLAB-03-006
	ctx.Data["EscapeStatus"], ctx.Data["WikiContentHTML"], err = pageRender(data) // slithub: BR-COLLAB-03-006
	if err != nil {
		ctx.ServerError("Render", err)
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	if rctx.TocShowInSection == markup.TocShowInSidebar && len(rctx.TocHeadingItems) > 0 {
		sb := strings.Builder{}
		markup.RenderTocHeadingItems(rctx, map[string]string{"open": ""}, &sb)
		ctx.Data["WikiSidebarTocHTML"] = template.HTML(sb.String())
	}

	if !isSideBar {
		sidebarContent, _, _, _ := wikiContentsByName(ctx, wikiGitRepo, commit, "_Sidebar")
		if ctx.Written() {
			return nil, nil, "" // slithub: BR-COLLAB-03-005
		}
		ctx.Data["WikiSidebarEscapeStatus"], ctx.Data["WikiSidebarHTML"], err = renderFn(sidebarContent)
		if err != nil {
			ctx.ServerError("Render", err)
			return nil, nil, "" // slithub: BR-COLLAB-03-005
		}
	}

	if !isFooter {
		footerContent, _, _, _ := wikiContentsByName(ctx, wikiGitRepo, commit, "_Footer")
		if ctx.Written() {
			return nil, nil, "" // slithub: BR-COLLAB-03-005
		}
		ctx.Data["WikiFooterEscapeStatus"], ctx.Data["WikiFooterHTML"], err = renderFn(footerContent)
		if err != nil {
			ctx.ServerError("Render", err)
			return nil, nil, "" // slithub: BR-COLLAB-03-005
		}
	}

	// get commit count - wiki revisions
	if ids, err := wikipage.PageCommits(ctx, wikiGitRepo, ctx.Repo.Repository.DefaultWikiBranch, pageFilename); err != nil { // slithub: BR-COLLAB-03-011
		log.Error("PageCommits: %v", err) // slithub: BR-COLLAB-03-011
	} else { // slithub: BR-COLLAB-03-011
		ctx.Data["CommitCount"] = int64(len(ids)) // slithub: BR-COLLAB-03-011
	} // slithub: BR-COLLAB-03-011

	return wikiGitRepo, entry, pageFilename // slithub: BR-COLLAB-03-005
}

func renderRevisionPage(ctx *context.Context) (*git.Repository, *git.TreeEntry, string) { // slithub: BR-COLLAB-03-005
	wikiGitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		if !git.IsErrNotExist(err) {
			ctx.ServerError("GetBranchCommit", err)
		}
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	// get requested page name
	pageName := wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))) // slithub: BR-COLLAB-03-005
	if len(pageName) == 0 {
		pageName = "Home"
	}

	displayName := wikipage.DisplayPath(string(pageName)) // slithub: BR-COLLAB-03-005
	ctx.Data["PageURL"] = wiki_service.WebPathToURLPath(pageName)
	ctx.Data["old_title"] = displayName
	ctx.Data["Title"] = displayName
	ctx.Data["title"] = displayName

	// lookup filename in wiki - get page content, gitTree entry , real filename
	_, entry, pageFilename, noEntry := wikiContentsByName(ctx, wikiGitRepo, commit, pageName)
	if noEntry {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki/?action=_pages")
	}
	if entry == nil || ctx.Written() {
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	// get commit count - wiki revisions
	ids, err := wikipage.PageCommits(ctx, wikiGitRepo, ctx.Repo.Repository.DefaultWikiBranch, pageFilename) // slithub: BR-COLLAB-03-011
	if err != nil {                                                                                         // slithub: BR-COLLAB-03-011
		ctx.ServerError("PageCommits", err) // slithub: BR-COLLAB-03-011
		return nil, nil, ""                 // slithub: BR-COLLAB-03-011
	} // slithub: BR-COLLAB-03-011
	commitsCount := int64(len(ids))        // slithub: BR-COLLAB-03-011
	ctx.Data["CommitCount"] = commitsCount // slithub: BR-COLLAB-03-011

	// get page
	page := max(ctx.FormInt("page"), 1)

	start := min(int(min(int64(page-1), commitsCount))*setting.Git.CommitsRangeSize, len(ids))                         // slithub: BR-COLLAB-03-011
	commitsHistory := wikiGitRepo.GetCommitsFromIDs(ctx, ids[start:min(start+setting.Git.CommitsRangeSize, len(ids))]) // slithub: BR-COLLAB-03-011
	ctx.Data["Commits"], err = git_service.ConvertFromGitCommit(ctx, commitsHistory, ctx.Repo.Repository, "")          // no current ref sub path for wiki commit list // slithub: BR-COLLAB-03-011 (gofmt alignment)
	if err != nil {
		ctx.ServerError("ConvertFromGitCommit", err)
		return nil, nil, "" // slithub: BR-COLLAB-03-005
	}

	pager := context.NewPagerBuilder(ctx).TotalCount(commitsCount).PerPageLimit(setting.Git.CommitsRangeSize).CurPage(page).Build()
	ctx.Data["Page"] = pager

	return wikiGitRepo, entry, pageFilename // slithub: BR-COLLAB-03-005
}

func renderEditPage(ctx *context.Context) {
	wikiGitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		if !git.IsErrNotExist(err) {
			ctx.ServerError("GetBranchCommit", err)
		}
		return
	}

	// get requested page name
	pageName := wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))) // slithub: BR-COLLAB-03-005
	if len(pageName) == 0 {
		pageName = "Home"
	}

	displayName := wikipage.DisplayPath(string(pageName)) // slithub: BR-COLLAB-03-005
	ctx.Data["PageURL"] = wiki_service.WebPathToURLPath(pageName)
	ctx.Data["old_title"] = displayName
	ctx.Data["Title"] = displayName
	ctx.Data["title"] = displayName

	// lookup filename in wiki -  gitTree entry , real filename
	entry, pageFilename, noEntry, isRaw := wikiEntryByName(ctx, wikiGitRepo, commit, pageName) // slithub: BR-COLLAB-03-005
	if noEntry {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki/?action=_pages")
	}
	if isRaw {
		ctx.HTTPError(http.StatusForbidden, "Editing of raw wiki files is not allowed")
	}
	if entry == nil || ctx.Written() {
		return
	}

	// get wiki page content
	data := wikiContentsByEntry(ctx, wikiGitRepo, entry)
	if ctx.Written() {
		return
	}

	ctx.Data["WikiEditContent"] = string(data)
	setWikiFormats(ctx, path.Ext(pageFilename)) // slithub: BR-COLLAB-03-005
}

// WikiPost renders post of wiki page
func WikiPost(ctx *context.Context) {
	switch ctx.FormString("action") {
	case "_new":
		if !ctx.Repo.Permission.CanWrite(unit.TypeWiki) {
			ctx.NotFound(nil)
			return
		}
		NewWikiPost(ctx)
		return
	case "_delete":
		if !ctx.Repo.Permission.CanWrite(unit.TypeWiki) {
			ctx.NotFound(nil)
			return
		}
		DeleteWikiPagePost(ctx)
		return
	case "_restore": // slithub: BR-COLLAB-03-011
		slithub_web.WikiRestorePost(ctx) // slithub: BR-COLLAB-03-011
		return                           // slithub: BR-COLLAB-03-011
	}

	if !ctx.Repo.Permission.CanWrite(unit.TypeWiki) {
		ctx.NotFound(nil)
		return
	}
	EditWikiPost(ctx)
}

// Wiki renders single wiki page
func Wiki(ctx *context.Context) {
	ctx.Data["CanWriteWiki"] = ctx.Repo.Permission.CanWrite(unit.TypeWiki) && !ctx.Repo.Repository.IsArchived

	switch ctx.FormString("action") {
	case "_pages":
		WikiPages(ctx)
		return
	case "_revision":
		WikiRevision(ctx)
		return
	case "_edit":
		if !ctx.Repo.Permission.CanWrite(unit.TypeWiki) {
			ctx.NotFound(nil)
			return
		}
		EditWiki(ctx)
		return
	case "_new":
		if !ctx.Repo.Permission.CanWrite(unit.TypeWiki) {
			ctx.NotFound(nil)
			return
		}
		NewWiki(ctx)
		return
	}

	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		ctx.Data["Title"] = ctx.Tr("repo.wiki")
		ctx.HTML(http.StatusOK, tplWikiStart)
		return
	}

	wikiGitRepo, entry, wikiPath := renderViewPage(ctx) // slithub: BR-COLLAB-03-005
	if ctx.Written() {
		return
	}
	if entry == nil {
		ctx.Data["Title"] = ctx.Tr("repo.wiki")
		ctx.HTML(http.StatusOK, tplWikiStart)
		return
	}

	if path.Ext(wikiPath) != ".md" && slithub_wiki.PageRenderer(wikiPath) == nil { // slithub: BR-COLLAB-03-006
		ctx.Data["FormatWarning"] = "File extension " + path.Ext(wikiPath) + " is not supported at the moment. Rendered as Markdown."
	}
	// Get last change information.
	lastCommit, err := wikiGitRepo.GetCommitByPath(ctx, wikiPath)
	if err != nil {
		ctx.ServerError("GetCommitByPath", err)
		return
	}
	ctx.Data["Committer"] = lastCommit.Committer
	if _, commit, err := findWikiRepoCommit(ctx); err != nil { // slithub: BR-COLLAB-03-005
		ctx.ServerError("findWikiRepoCommit", err) // slithub: BR-COLLAB-03-005
		return                                     // slithub: BR-COLLAB-03-005
	} else if ctx.Data["SlithubWikiAttachments"], err = slithub_wiki.Attachments(ctx, wikiGitRepo, commit, wikiPath); err != nil { // slithub: BR-COLLAB-03-005
		ctx.ServerError("Attachments", err) // slithub: BR-COLLAB-03-005
		return                              // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005

	ctx.HTML(http.StatusOK, tplWikiView)
}

// WikiRevision renders file revision list of wiki page
func WikiRevision(ctx *context.Context) {
	ctx.Data["CanWriteWiki"] = ctx.Repo.Permission.CanWrite(unit.TypeWiki) && !ctx.Repo.Repository.IsArchived

	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		ctx.Data["Title"] = ctx.Tr("repo.wiki")
		ctx.HTML(http.StatusOK, tplWikiStart)
		return
	}

	wikiGitRepo, entry, wikiPath := renderRevisionPage(ctx) // slithub: BR-COLLAB-03-005
	if ctx.Written() {
		return
	}
	if entry == nil {
		ctx.Data["Title"] = ctx.Tr("repo.wiki")
		ctx.HTML(http.StatusOK, tplWikiStart)
		return
	}

	// Get last change information.
	lastCommit, err := wikiGitRepo.GetCommitByPath(ctx, wikiPath)
	if err != nil {
		ctx.ServerError("GetCommitByPath", err)
		return
	}
	ctx.Data["Committer"] = lastCommit.Committer

	ctx.HTML(http.StatusOK, tplWikiRevision)
}

// WikiPages render wiki pages list page
func WikiPages(ctx *context.Context) {
	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki")
		return
	}

	ctx.Data["Title"] = ctx.Tr("repo.wiki.pages")
	ctx.Data["CanWriteWiki"] = ctx.Repo.Permission.CanWrite(unit.TypeWiki) && !ctx.Repo.Repository.IsArchived

	wikiGitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki")
		return
	}

	pages, err := wikiPageList(ctx, wikiGitRepo, commit) // slithub: BR-COLLAB-03-005
	if err != nil {                                      // slithub: BR-COLLAB-03-005
		ctx.ServerError("wikiPageList", err) // slithub: BR-COLLAB-03-005
		return                               // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	ctx.Data["Pages"] = pages

	ctx.HTML(http.StatusOK, tplWikiPages)
}

// WikiRaw outputs raw blob requested by user (image for example)
func WikiRaw(ctx *context.Context) {
	wikiGitRepo, commit, err := findWikiRepoCommit(ctx)
	if err != nil {
		if git.IsErrNotExist(err) {
			ctx.NotFound(nil)
			return
		}
		ctx.ServerError("findEntryForfile", err)
		return
	}

	if wikiRawUpload(ctx, wikiGitRepo, commit) { // slithub: BR-COLLAB-03-005
		return // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	providedWebPath := wiki_service.WebPathFromRequest(ctx.PathParamRaw("*"))
	providedGitPath := wiki_service.WebPathToGitPath(providedWebPath)
	var entry *git.TreeEntry
	if commit != nil {
		// Try to find a file with that name
		entry, err = findEntryForFile(ctx, wikiGitRepo, commit, providedGitPath)
		if err != nil && !git.IsErrNotExist(err) {
			ctx.ServerError("findFile", err)
			return
		}

		if entry == nil {
			// Try to find a wiki page with that name
			providedGitPath = strings.TrimSuffix(providedGitPath, ".md")
			entry, err = findEntryForFile(ctx, wikiGitRepo, commit, providedGitPath)
			if err != nil && !git.IsErrNotExist(err) {
				ctx.ServerError("findFile", err)
				return
			}
		}
	}

	if entry != nil && !entry.IsDir() && !entry.IsSubModule() { // slithub: BR-COLLAB-03-005
		if err = common.ServeBlob(ctx.Base, ctx.Repo.Repository, ctx.Repo.TreePath, entry.Blob(wikiGitRepo), nil); err != nil {
			ctx.ServerError("ServeBlob", err)
		}
		return
	}

	ctx.NotFound(nil)
}

func wikiHandleEditError(ctx *context.Context, wikiName wiki_service.WebPath, err error) {
	if repo_model.IsErrWikiReservedName(err) {
		ctx.JSONErrorWithField(ctx.Tr("repo.wiki.reserved_page", wikiName), "title")
	} else if repo_model.IsErrWikiAlreadyExist(err) {
		ctx.JSONErrorWithField(ctx.Tr("repo.wiki.page_already_exists"), "title")
	} else {
		ctx.ServerError("EditWiki", err)
	}
}

// NewWiki render wiki create page
func NewWiki(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("repo.wiki.new_page")

	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		ctx.Data["title"] = "Home"
	}
	if ctx.FormString("title") != "" {
		ctx.Data["title"] = ctx.FormString("title")
	}

	setWikiFormats(ctx, ".md")                    // slithub: BR-COLLAB-03-005
	if prepareWikiTemplates(ctx); ctx.Written() { // slithub: BR-COLLAB-03-005
		return // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	ctx.HTML(http.StatusOK, tplWikiNew)
}

// NewWikiPost response for wiki create request
func NewWikiPost(ctx *context.Context) {
	form := context.GetFetchActionForm[*forms.WikiEditForm](ctx)
	if form == nil {
		return
	}

	if form.Message == "" { // slithub: BR-COLLAB-03-005
		form.Message = ctx.Locale.TrString("repo.editor.add", form.Title) // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	wikiName, err := slithub_wiki.TitleToWebPath(form.Title) // slithub: BR-COLLAB-03-005
	if err != nil {                                          // slithub: BR-COLLAB-03-005
		wikiHandleEditError(ctx, wiki_service.WebPath(form.Title), err) // slithub: BR-COLLAB-03-005
		return                                                          // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	if !saveWikiPage(ctx, form, slithub_wiki.SaveOptions{New: wikiName, IsNew: true}) { // slithub: BR-COLLAB-03-005
		return // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005

	notify_service.NewWikiPage(ctx, ctx.Doer, ctx.Repo.Repository, string(wikiName), form.Message)

	ctx.JSONRedirect(ctx.Repo.RepoLink + "/wiki/" + wiki_service.WebPathToURLPath(wikiName))
}

// EditWiki render wiki modify page
func EditWiki(ctx *context.Context) {
	ctx.Data["PageIsWikiEdit"] = true

	if !repo_service.HasWiki(ctx, ctx.Repo.Repository) {
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki")
		return
	}

	renderEditPage(ctx)
	if ctx.Written() {
		return
	}

	ctx.HTML(http.StatusOK, tplWikiNew)
}

// EditWikiPost response for wiki modify request
func EditWikiPost(ctx *context.Context) {
	form := context.GetFetchActionForm[*forms.WikiEditForm](ctx)
	if form == nil {
		return
	}

	oldWikiName := util.IfZero(wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))), "Home") // slithub: BR-COLLAB-03-005
	if form.Message == "" {                                                                                  // slithub: BR-COLLAB-03-005
		form.Message = ctx.Locale.TrString("repo.editor.update", form.Title) // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	// only a changed title moves a page and is checked: the form of an old page shows a title that may be refused today // slithub: BR-COLLAB-03-005
	newWikiName := oldWikiName                                   // slithub: BR-COLLAB-03-005
	if form.Title != wikipage.DisplayPath(string(oldWikiName)) { // slithub: BR-COLLAB-03-005
		var err error                                                               // slithub: BR-COLLAB-03-005
		if newWikiName, err = slithub_wiki.TitleToWebPath(form.Title); err != nil { // slithub: BR-COLLAB-03-005
			wikiHandleEditError(ctx, wiki_service.WebPath(form.Title), err) // slithub: BR-COLLAB-03-005
			return                                                          // slithub: BR-COLLAB-03-005
		} // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005
	if !saveWikiPage(ctx, form, slithub_wiki.SaveOptions{Old: oldWikiName, New: newWikiName}) { // slithub: BR-COLLAB-03-005
		return // slithub: BR-COLLAB-03-005
	} // slithub: BR-COLLAB-03-005

	notify_service.EditWikiPage(ctx, ctx.Doer, ctx.Repo.Repository, string(newWikiName), form.Message)

	ctx.JSONRedirect(ctx.Repo.RepoLink + "/wiki/" + wiki_service.WebPathToURLPath(newWikiName))
}

// DeleteWikiPagePost delete wiki page
func DeleteWikiPagePost(ctx *context.Context) {
	wikiName := wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))) // slithub: BR-COLLAB-03-010
	wikiName = util.IfZero(wikiName, "Home")
	if err := wiki_service.DeleteWikiPage(ctx, ctx.Doer, ctx.Repo.Repository, wikiName); err != nil {
		ctx.ServerError("DeleteWikiPage", err)
		return
	}

	notify_service.DeleteWikiPage(ctx, ctx.Doer, ctx.Repo.Repository, string(wikiName))

	ctx.JSONRedirect(ctx.Repo.RepoLink + "/wiki/")
}
