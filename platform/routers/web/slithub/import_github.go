// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-MIG-01-007

import (
	"net/http"
	"strconv"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	"gitea.dev/services/migrations"
	slithub_importer "gitea.dev/services/slithub/importer"
	slithub_importoauth "gitea.dev/services/slithub/importoauth"
)

// githubOAuthOpen is true only while OAuth is configured and no switch stops a GitHub import.
func githubOAuthOpen() bool {
	return slithub_importoauth.Configured() && !setting.Repository.DisableMigrations &&
		slithub_importer.CheckStart(slithub_importer.SourceKey(structs.GithubService.Name())) == nil && slithub_egress.DestMigration.On()
}

// ImportGithubAuthorize sends the user to the consent page of the configured host.
func ImportGithubAuthorize(ctx *context.Context) {
	if !githubOAuthOpen() {
		ctx.NotFound(nil)
		return
	}
	to, err := slithub_importoauth.Begin(ctx.Session, ctx.Doer.ID, ctx.FormInt64("org"))
	if err != nil {
		ctx.ServerError("importoauth.Begin", err)
		return
	}
	ctx.Redirect(to)
}

// ImportGithubCallback takes the answer of the host and returns to the import form.
func ImportGithubCallback(ctx *context.Context) {
	if !githubOAuthOpen() {
		ctx.NotFound(nil)
		return
	}
	var orgID int64
	refused := ctx.FormString("error") != ""
	if refused {
		orgID = slithub_importoauth.Abandon(ctx.Session, ctx.Doer.ID)
		log.Info("GitHub import authorisation of user %d: the host answered with an error", ctx.Doer.ID)
	} else {
		client := &http.Client{
			Transport:     migrations.NewMigrationHTTPTransport(slithub_egress.DestMigration),
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		var err error
		orgID, err = slithub_importoauth.Finish(ctx, client, ctx.Session, ctx.Doer.ID, ctx.FormString("state"), ctx.FormString("code"))
		if err != nil {
			refused = true
			log.Info("GitHub import authorisation of user %d did not complete: %v", ctx.Doer.ID, err)
		}
	}
	if refused {
		ctx.Flash.Error(ctx.Tr("slithub.migrate.github_oauth_failed"))
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.migrate.github_oauth_done"))
	}
	ctx.Redirect(setting.AppSubURL + "/repo/migrate?service_type=" + strconv.Itoa(int(structs.GithubService)) + "&org=" + strconv.FormatInt(orgID, 10))
}

// ImportGithubData gives the GitHub import form the configured host and whether an authorisation is ready.
func ImportGithubData(ctx *context.Context) {
	if !githubOAuthOpen() {
		return
	}
	ctx.Data["SlithubGithubOAuthHost"] = slithub_importoauth.Host()
	ctx.Data["SlithubGithubOAuthGranted"] = slithub_importoauth.Granted(ctx.Session, ctx.Doer.ID)
}

// ImportGithubToken fills the access token of a GitHub import that has no credential of its own from the user's
// authorisation. used is true only then; refusal is the form error of an import that must not get the token. The token
// goes into opts only, never into the form that may be shown again.
func ImportGithubToken(ctx *context.Context, form *forms.MigrateRepoForm, opts *migrations.MigrateOptions) (used bool, refusal string) {
	if form.Service != structs.GithubService || opts.AuthToken != "" || opts.AuthUsername != "" || !githubOAuthOpen() {
		return false, ""
	}
	token, ok := slithub_importoauth.Token(ctx.Session, ctx.Doer.ID, opts.CloneAddr)
	if !ok {
		return false, ""
	}
	if opts.Mirror { // a mirror would keep the token
		return false, ctx.Locale.TrString("slithub.migrate.github_oauth_mirror")
	}
	opts.AuthToken = token
	return true, ""
}
