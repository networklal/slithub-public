// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_issuequery "gitea.dev/services/slithub/issuequery"
	slithub_search "gitea.dev/services/slithub/search"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

const tplSearchResults templates.TplName = "slithub/search/results"

type searchLink struct {
	Key, Name, URL string
	Count          int64
	HasCount       bool
	Active         bool
}

// Search renders the results view /-/search (BR-SEARCH-01-001).
func Search(ctx *context.Context) {
	// PostgreSQL refuses invalid UTF-8 and NUL in a bound text (A-414 13)
	clean := func(key string) string {
		return strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(ctx.FormString(key), ""), "\x00", ""))
	}
	text := clean("search")
	raw := ctx.FormString("scope")
	overdue := ctx.DoerNeedTwoFactorAuth() // slithub: BR-IAM-01-024 (SA-40)
	if overdue && raw != "" {
		ctx.NotFound(nil)
		return
	}
	scope, err := slithub_search.ParseScope(ctx, ctx.Doer, raw)
	if errors.Is(err, slithub_search.ErrScopeNotFound) {
		ctx.NotFound(nil)
		return
	} else if err != nil {
		ctx.ServerError("ParseScope", err)
		return
	}
	// the scope gate (SA-38): a refusal answers as an unknown scope
	refused := func(ownerID int64) bool {
		return slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Session: ctx.Session, Doer: ctx.Doer, OwnerID: ownerID, Path: ctx.Req.URL.Path, Conceal: true}) != nil
	}
	switch scope.Kind {
	case slithub_search.Repo:
		if refused(scope.Repo.OwnerID) {
			ctx.NotFound(nil)
			return
		}
	case slithub_search.Group:
		if refused(scope.Org.ID) {
			ctx.NotFound(nil)
			return
		}
	}
	var hide func(int64) bool
	if slithub_ssoenforce.Gated(ctx) {
		hide = slithub_ssoenforce.HiddenWeb(ctx, ctx.Data, ctx.Session, ctx.Doer)
	}

	page := min(max(ctx.FormInt("page"), 1), 1_000_000) // a huge page would overflow the offset
	language := clean("language")
	sortParam := ctx.FormString("sort")
	res, err := slithub_search.Run(ctx, &slithub_search.Request{
		Doer: ctx.Doer, Scope: scope, Type: ctx.FormString("type"), Text: text,
		Language: language, Page: page, Hide: hide, NoRun: overdue, Sort: sortParam,
	})
	if err != nil {
		ctx.ServerError("Search", err)
		return
	}

	// link keeps the query; a scope link drops the type and a type link the page and language (SA-5)
	link := func(params ...string) string {
		v := url.Values{"search": {text}}
		for i := 0; i+1 < len(params); i += 2 {
			if params[i+1] != "" {
				v.Set(params[i], params[i+1])
			}
		}
		return setting.AppSubURL + "/-/search?" + v.Encode()
	}

	var tabs []searchLink
	for _, t := range res.Types {
		n, ok := res.Counts[t]
		tabs = append(tabs, searchLink{Key: t, URL: link("scope", scope.Value(), "type", t), Count: n, HasCount: ok, Active: t == res.Type})
	}

	var scopes []searchLink
	scopeName := ctx.Locale.TrString("slithub.search.scope_all")
	addScope := func(key, value string, active bool) {
		scopes = append(scopes, searchLink{Name: ctx.Locale.TrString(key), URL: link("scope", value), Active: active})
	}
	switch scope.Kind {
	case slithub_search.Repo:
		scopeName = scope.Repo.OwnerName + "/" + scope.Repo.Name
		addScope("slithub.search.scope_repo", scope.Value(), true)
		if owner := scope.Repo.Owner; owner.IsOrganization() && slithub_search.GroupVisible(ctx, owner, ctx.Doer) && !refused(owner.ID) {
			addScope("slithub.search.scope_group", (&slithub_search.Scope{Kind: slithub_search.Group, Org: owner}).Value(), false)
		}
	case slithub_search.Group:
		scopeName = scope.Org.Name
		if path, ok := grouptree.PathOf(scope.Org.ID); ok { // a subgroup: the path, not the internal name
			if scopeName, err = url.PathUnescape(path); err != nil {
				ctx.ServerError("PathUnescape", err)
				return
			}
		}
		addScope("slithub.search.scope_group", scope.Value(), true)
	}
	addScope("slithub.search.scope_all", "", scope.Kind == slithub_search.Instance)

	if !slices.Contains(res.Sorts, sortParam) {
		sortParam = ""
	}
	var languages []searchLink
	for _, l := range res.Languages {
		active := l.Name == language
		next := l.Name
		if active {
			next = ""
		}
		languages = append(languages, searchLink{Name: l.Name, Count: l.Count, Active: active, URL: link("scope", scope.Value(), "type", res.Type, "language", next, "sort", sortParam)})
	}

	// a sort: token wins over the parameter, so the control links carry the text without it (BR-SEARCH-01-020)
	var sorts []searchLink
	stripped := slithub_issuequery.Strip(text, slithub_issuequery.StripSort)
	if stripped != "" && int64(utf8.RuneCountInString(stripped)) >= registry.Int(registry.KeySearchMinQueryLength, registry.Scope{}) {
		for _, key := range res.Sorts {
			label := "repo.issues.filter_sort." + key
			switch key {
			case "newest":
				label = "repo.issues.filter_sort.latest"
			case "relevance":
				label = "slithub.search.sort_relevance"
			}
			sorts = append(sorts, searchLink{Key: label, Active: key == res.Sort, URL: link("search", stripped, "scope", scope.Value(), "type", res.Type, "language", language, "sort", key)})
		}
	}

	pager := context.NewPagerBuilder(ctx).TotalCount(res.Counts[res.Type]).PerPageLimit(setting.UI.ExplorePagingNum).CurPage(page).Build()

	ctx.Data["Title"] = ctx.Tr("slithub.search.title")
	ctx.Data["Page"] = pager
	ctx.Data["Tabs"] = tabs
	ctx.Data["Scopes"] = scopes
	ctx.Data["ScopeName"] = scopeName
	ctx.Data["Languages"] = languages
	ctx.Data["Sorts"] = sorts
	ctx.Data["Notices"] = res.Notices
	ctx.Data["Refused"] = res.Refused
	ctx.Data["Items"] = res.Items
	ctx.Data["ActiveType"] = res.Type
	ctx.Data["SlithubSearchQuery"] = text
	ctx.Data["SlithubSearchScope"] = scope.Value()
	ctx.HTML(http.StatusOK, tplSearchResults)
}
