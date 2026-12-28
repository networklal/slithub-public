// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"
)

const (
	tplRepoAccessTokens templates.TplName = "slithub/repo/access_tokens"
	tplOrgAccessTokens  templates.TplName = "slithub/org/access_tokens"
	resourceTokenDay                      = 24 * time.Hour // unit constant (A-50)
)

// resourcePerms maps the resource-type rows of the token form to the upstream scope categories (contract S26 D).
var resourcePerms = []struct{ field, category string }{
	{"slithub_perm_contents", "repository"},
	{"slithub_perm_issues", "issue"},
	{"slithub_perm_packages", "package"},
}

// TokenRestrictionForm reads the restriction fields of the token form (BR-IAM-05-003): for "all" it returns names
// unchanged and nil; otherwise the resource-type table replaces the three repository categories. A form error is
// answered with the rule text and ok false.
func TokenRestrictionForm(ctx *context.Context, owner *user_model.User, names []string) ([]string, *tokenscope.Restriction, bool) {
	mode := ctx.FormString("slithub_repo_access")
	if mode == "" || mode == "all" {
		return names, nil, true
	}
	r := &tokenscope.Restriction{OwnerID: ctx.FormInt64("slithub_owner")}
	if r.OwnerID == 0 {
		r.OwnerID = owner.ID
	}
	if mode == "selected" {
		if err := slithub_token.CheckRepoCount(len(ctx.Req.Form["slithub_repo"])); err != nil {
			ctx.JSONError(err.Error())
			return nil, nil, false
		}
		for _, s := range ctx.Req.Form["slithub_repo"] {
			if id, err := strconv.ParseInt(s, 10, 64); err == nil && id > 0 && !slices.Contains(r.RepoIDs, id) {
				r.RepoIDs = append(r.RepoIDs, id)
			}
		}
		if len(r.RepoIDs) == 0 {
			ctx.JSONError("repositories: rule empty: select at least one repository")
			return nil, nil, false
		}
	}
	out := make([]string, 0, len(names)+len(resourcePerms))
	for _, n := range names {
		_, cat, _ := strings.Cut(n, ":")
		if !slices.ContainsFunc(resourcePerms, func(p struct{ field, category string }) bool { return p.category == cat }) {
			out = append(out, n)
		}
	}
	for _, p := range resourcePerms {
		if v := ctx.FormString(p.field); v == "read" || v == "write" {
			out = append(out, v+":"+p.category)
		}
	}
	return out, r, true
}

// RefuseGitToken applies tokenscope.Check on Git over HTTP (repo nil: push-to-create); isPull is the read or write of
// httpBase, decided from the service: upload-pack and upload-archive read, receive-pack writes, the dumb protocol reads
// on GET and HEAD (X11-16, X12-07, BR-IAM-05-008 Rule 3).
func RefuseGitToken(ctx *context.Context, owner *user_model.User, repo *repo_model.Repository, isPull bool) bool {
	id, checked := tokenscope.CheckedCredential(ctx.Data)
	if !checked || ctx.Doer == nil || owner == nil {
		return false
	}
	req := tokenscope.Request{TokenID: id, Doer: ctx.Doer, Owner: owner, Read: isPull, GrantID: tokenscope.CredentialGrantID(ctx.Data)}
	if repo != nil {
		req.RepoID, req.RepoPrivate = repo.ID, repo.IsPrivate
	}
	err := tokenscope.Check(ctx, req)
	if err == nil {
		return false
	}
	// a rule text names the owner, so only a caller who may know the owner or the repository reads it // slithub: BR-REPO-01-029
	known := slithub_oauthapproval.Visible(ctx, ctx.Doer, owner, nil) || repo != nil && slithub_oauthapproval.Visible(ctx, ctx.Doer, owner, repo) // slithub: BR-REPO-01-029
	switch {
	case errors.Is(err, tokenscope.ErrOutside), !known: // slithub: BR-REPO-01-029
		ctx.PlainText(http.StatusNotFound, "Repository not found")
	case errors.Is(err, tokenscope.ErrAppRestricted): // contract S42 Reading R3
		ctx.PlainText(http.StatusForbidden, err.Error())
	default:
		ctx.PlainText(http.StatusUnauthorized, err.Error())
	}
	return true
}

// resourceTokenPage fills the shared data of the two Access tokens pages.
func resourceTokenPage(ctx *context.Context, kind string, repo *repo_model.Repository, org *organization.Organization) bool {
	ctx.Data["Title"] = ctx.Tr("slithub.resource_token.title")
	scope := registry.Scope{Kind: registry.ScopeInstance}
	if org != nil {
		scope = slithub_setting.ScopeOfOrg(org.AsUser())
	} else if repo.Owner != nil && repo.Owner.IsOrganization() {
		scope = slithub_setting.ScopeOfOrg(repo.Owner)
	}
	days := registry.Int(registry.KeyResourceTokenDefaultDays, scope)
	ctx.Data["SlithubExpiryDefault"] = time.Now().UTC().Add(time.Duration(days) * resourceTokenDay).Format(time.DateOnly)
	ctx.Data["SlithubRoles"] = []string{tokenscope.RoleReporter, tokenscope.RoleDeveloper, tokenscope.RoleMaintainer}
	ctx.Data["SlithubKind"] = kind
	list, _, err := slithub_token.ListResourceTokens(ctx, ctx.Doer, kind, repo, org, db.ListOptions{})
	if err != nil {
		if errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrNotExist) {
			ctx.NotFound(err)
			return false
		}
		ctx.ServerError("ListResourceTokens", err)
		return false
	}
	ctx.Data["SlithubResourceTokens"] = list
	return true
}

func resourceTokenPost(ctx *context.Context, kind string, repo *repo_model.Repository, org *organization.Organization, link string, tpl templates.TplName) {
	expiry, ok := FormExpiry(ctx, ctx.FormString("expires_at"))
	if !ok {
		return
	}
	name := strings.TrimSpace(ctx.FormString("name"))
	if name == "" || len(name) > 20 { // MaxSize(20), A-50: keeps the bot login within the 40-character name width
		ctx.Flash.Error("name: rule length: a token name of 1 to 20 characters is required")
		ctx.Redirect(link)
		return
	}
	res, err := slithub_credential.CreateResourceToken(ctx, ctx.Doer, slithub_token.ResourceTokenOptions{
		Kind: kind, Repo: repo, Org: org, Name: name, Role: ctx.FormString("role"), ExpiresAt: expiry,
	})
	if err != nil {
		if errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrAlreadyExist) ||
			errors.Is(err, util.ErrNotExist) || errors.Is(err, util.ErrInvalidArgument) || user_model.IsErrUserAlreadyExist(err) ||
			db.IsErrNameReserved(err) || db.IsErrNamePatternNotAllowed(err) || db.IsErrNameCharsNotAllowed(err) {
			ctx.Flash.Error(err.Error())
			ctx.Redirect(link)
			return
		}
		ctx.ServerError("CreateResourceToken", err)
		return
	}
	if !resourceTokenPage(ctx, kind, repo, org) {
		return
	}
	ctx.Data["SlithubNewTokenValue"] = res.Token.Token
	ctx.HTML(http.StatusOK, tpl)
}

// RepoAccessTokens shows the project access tokens page (GET /{owner}/{repo}/settings/access_tokens).
func RepoAccessTokens(ctx *context.Context) {
	ctx.Data["PageIsSettingsSlithubAccessTokens"] = true
	if resourceTokenPage(ctx, tokenscope.KindProject, ctx.Repo.Repository, nil) {
		ctx.HTML(http.StatusOK, tplRepoAccessTokens)
	}
}

// RepoAccessTokensPost creates a project access token (BR-IAM-05-013).
func RepoAccessTokensPost(ctx *context.Context) {
	ctx.Data["PageIsSettingsSlithubAccessTokens"] = true
	resourceTokenPost(ctx, tokenscope.KindProject, ctx.Repo.Repository, nil, ctx.Repo.RepoLink+"/settings/access_tokens", tplRepoAccessTokens)
}

// OrgAccessTokens shows the group access tokens page (GET /org/{org}/settings/access_tokens).
func OrgAccessTokens(ctx *context.Context) {
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgAccessTokens"] = true
	if resourceTokenPage(ctx, tokenscope.KindGroup, nil, ctx.Org.Organization) {
		ctx.HTML(http.StatusOK, tplOrgAccessTokens)
	}
}

// OrgAccessTokensPost creates a group access token (BR-IAM-05-013).
func OrgAccessTokensPost(ctx *context.Context) {
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgAccessTokens"] = true
	resourceTokenPost(ctx, tokenscope.KindGroup, nil, ctx.Org.Organization, ctx.Org.OrgLink+"/settings/access_tokens", tplOrgAccessTokens)
}
