// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strings"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const (
	tplAdminCompanyLinks templates.TplName = "slithub/admin/company_links"
	tplOrgCompanyLinks   templates.TplName = "slithub/org/company_links"
	tplRepoCompanyLinks  templates.TplName = "slithub/repo/company_links"

	companyLinkRows    = 20 // the most rows the form shows and takes (registry bound of links.company)
	companyLinkNewRows = 3  // empty rows offered for new links
)

// companyLinksPage is one level's settings page.
type companyLinksPage struct {
	scope registry.Scope
	link  string
	tpl   templates.TplName
}

func adminCompanyLinksPage(ctx *context.Context) (companyLinksPage, bool) {
	ctx.Data["PageIsAdminSlithubCompanyLinks"] = true
	return companyLinksPage{slithub_setting.ScopeInstance(), setting.AppSubURL + "/-/admin/company_links", tplAdminCompanyLinks}, true
}

func orgCompanyLinksPage(ctx *context.Context) (companyLinksPage, bool) {
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgCompanyLinks"] = true
	return companyLinksPage{slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser()), ctx.Org.OrgLink + "/settings/company_links", tplOrgCompanyLinks}, true
}

func repoCompanyLinksPage(ctx *context.Context) (companyLinksPage, bool) {
	ctx.Data["PageIsSettingsSlithubCompanyLinks"] = true
	s, err := slithub_setting.ScopeOfRepo(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.ServerError("ScopeOfRepo", err)
		return companyLinksPage{}, false
	}
	return companyLinksPage{s, ctx.Repo.RepoLink + "/settings/company_links", tplRepoCompanyLinks}, true
}

// AdminCompanyLinks shows the instance links (contract W18-PLANS01b 4.3).
func AdminCompanyLinks(ctx *context.Context) { companyLinksGet(ctx, adminCompanyLinksPage) }

// AdminCompanyLinksPost saves the instance links.
func AdminCompanyLinksPost(ctx *context.Context) { companyLinksPost(ctx, adminCompanyLinksPage) }

// OrgCompanyLinks shows the links of a group.
func OrgCompanyLinks(ctx *context.Context) { companyLinksGet(ctx, orgCompanyLinksPage) }

// OrgCompanyLinksPost saves the links of a group.
func OrgCompanyLinksPost(ctx *context.Context) { companyLinksPost(ctx, orgCompanyLinksPage) }

// RepoCompanyLinks shows the links of a repository.
func RepoCompanyLinks(ctx *context.Context) { companyLinksGet(ctx, repoCompanyLinksPage) }

// RepoCompanyLinksPost saves the links of a repository.
func RepoCompanyLinksPost(ctx *context.Context) { companyLinksPost(ctx, repoCompanyLinksPage) }

func companyLinksRender(ctx *context.Context, p companyLinksPage, rows []registry.CompanyLink) {
	ctx.Data["Title"] = ctx.Tr("slithub.company_links.title")
	ctx.Data["SlithubCompanyLinksLink"] = p.link
	shown := make([]registry.CompanyLink, max(len(rows), min(len(rows)+companyLinkNewRows, companyLinkRows)))
	copy(shown, rows)
	ctx.Data["SlithubCompanyLinkRows"] = shown
	ctx.HTML(http.StatusOK, p.tpl)
}

func companyLinksGet(ctx *context.Context, page func(*context.Context) (companyLinksPage, bool)) {
	if p, ok := page(ctx); ok {
		companyLinksRender(ctx, p, registry.CompanyLinks(string(p.scope.Kind), p.scope.ID))
	}
}

// companyLinkPairs pairs the repeated form fields, trims them and drops empty rows. ok is false for a form the page
// never sends; bad is the number, counted in kept rows, of the first row that would not parse back as typed (0: none).
func companyLinkPairs(names, urls []string) (rows []registry.CompanyLink, bad int, ok bool) {
	if len(names) == 0 || len(names) != len(urls) || len(names) > companyLinkRows {
		return nil, 0, false
	}
	for i := range names {
		row := registry.CompanyLink{Name: strings.TrimSpace(names[i]), URL: strings.TrimSpace(urls[i])}
		if row.Name == "" && row.URL == "" {
			continue
		}
		rows = append(rows, row)
		if bad == 0 && (row.URL == "" || strings.Contains(row.URL, " ") || strings.ContainsAny(row.Name+row.URL, "\r\n")) {
			bad = len(rows)
		}
	}
	return rows, bad, true
}

func companyLinksText(rows []registry.CompanyLink) string {
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = r.Name + " " + r.URL
	}
	return strings.Join(lines, "\n")
}

func companyLinksPost(ctx *context.Context, page func(*context.Context) (companyLinksPage, bool)) {
	p, found := page(ctx)
	if !found {
		return
	}
	if err := ctx.Req.ParseForm(); err != nil {
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	rows, bad, ok := companyLinkPairs(ctx.Req.PostForm["link_name"], ctx.Req.PostForm["link_url"])
	if !ok {
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	if bad > 0 {
		ctx.Flash.Error(ctx.Tr("slithub.company_links.bad_row", bad), true)
		companyLinksRender(ctx, p, rows)
		return
	}
	values, unset := map[string]any{registry.KeyLinksCompany: companyLinksText(rows)}, []string(nil)
	if len(rows) == 0 {
		values, unset = nil, []string{registry.KeyLinksCompany}
	}
	if err := slithub_setting.SetManyAs(ctx, ctx.Doer, p.scope, values, unset); err != nil {
		if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) &&
			!errors.Is(err, util.ErrNotExist) && !errors.Is(err, util.ErrInvalidArgument) {
			ctx.ServerError("SetManyAs", err)
			return
		}
		ctx.Flash.Error(err.Error(), true)
		companyLinksRender(ctx, p, rows)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.company_links.saved"))
	ctx.Redirect(p.link)
}
