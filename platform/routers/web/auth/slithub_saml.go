// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-001

import (
	"net/http"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"        // slithub: BR-IAM-03-020
	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-IAM-06-010
	"gitea.dev/services/context"
	slithub_dirgroup "gitea.dev/services/slithub/dirgroup" // slithub: BR-IAM-04-016
	slithub_saml "gitea.dev/services/slithub/saml"
	slithub_signin "gitea.dev/services/slithub/signin"         // slithub: BR-IAM-03-020
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce" // slithub: BR-IAM-03-005
)

// Wiring of the SAML routes (contract S19 section 4): the rules live in services/slithub/saml; this file sits in
// package auth only because it calls the unexported sign-in, create and link-page functions (A-119 candidate).

func samlSource(ctx *context.Context) *auth.Source {
	src, err := slithub_saml.SourceByName(ctx, ctx.PathParam("source"))
	if err != nil {
		ctx.ServerError("saml.SourceByName", err)
		return nil
	}
	if src == nil {
		ctx.NotFound(nil)
	}
	return src
}

// SignInSAML starts SP-initiated sign-in (GET /user/saml/{source}).
func SignInSAML(ctx *context.Context) {
	src := samlSource(ctx)
	if src == nil {
		return
	}
	if !slithub_saml.Usable(ctx, src) {
		ctx.NotFound(nil)
		return
	}
	slithub_saml.StartLogin(ctx, src)
}

// SAMLMetadata serves the SP metadata (GET /user/saml/{source}/metadata).
func SAMLMetadata(ctx *context.Context) {
	src := samlSource(ctx)
	if src == nil {
		return
	}
	if slithub_saml.Overridden(ctx, src) { // BR-IAM-03-001 Rule 1a
		ctx.NotFound(nil)
		return
	}
	slithub_saml.WriteMetadata(ctx, src)
}

// SAMLACS consumes the IdP response (POST /user/saml/{source}/acs).
func SAMLACS(ctx *context.Context) {
	src := samlSource(ctx)
	if src == nil {
		return
	}
	if !slithub_saml.Usable(ctx, src) {
		ctx.NotFound(nil)
		return
	}
	id, check, err := slithub_saml.HandleResponse(ctx, src)
	if err != nil {
		ctx.ServerError("saml.HandleResponse", err)
		return
	}
	if check != "" {
		slithub_saml.Reject(ctx, src, check)
		return
	}
	outcome, u, gothUser, err := slithub_saml.Resolve(ctx, src, id)
	if err != nil {
		ctx.ServerError("saml.Resolve", err)
		return
	}
	switch outcome {
	case slithub_saml.OutcomeDone:
		return
	case slithub_saml.OutcomeLink:
		showLinkingLogin(ctx, src.ID, gothUser)
		return
	case slithub_saml.OutcomeCreate:
		overwrites := &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(!setting.OAuth2Client.RegisterEmailConfirm && !setting.Service.RegisterManualConfirm)}
		ok := createAndHandleCreatedUser(ctx, "", nil, u, overwrites, nil)
		if u.ID != 0 {
			if err := slithub_saml.LinkCreated(ctx, src, u, gothUser); err != nil {
				if !ctx.Written() {
					ctx.ServerError("saml.LinkCreated", err)
				}
				return
			}
		}
		if !ok {
			return
		}
	}
	if err := slithub_dirgroup.SyncSAML(ctx, src, u, id.Attributes["groups"]); err != nil { // slithub: BR-IAM-04-016
		ctx.ServerError("dirgroup.SyncSAML", err) // slithub: BR-IAM-04-016
		return                                    // slithub: BR-IAM-04-016
	} // slithub: BR-IAM-04-016
	if u.ProhibitLogin || !u.IsActive {
		slithub_web.BlockMessageFor(ctx, u.ID) // slithub: BR-IAM-06-010
		ctx.Data["Title"] = ctx.Tr("auth.prohibit_login")
		ctx.HTML(http.StatusOK, "user/auth/prohibit_login")
		return
	}
	if err := slithub_saml.SyncAdmin(ctx, src, u, id.Attributes["administrator"]); err != nil { // slithub: BR-IAM-03-001
		ctx.ServerError("saml.SyncAdmin", err) // slithub: BR-IAM-03-001
		return                                 // slithub: BR-IAM-03-001
	} // slithub: BR-IAM-03-001
	if err := slithub_ssoenforce.BeginSSO(ctx, ctx.Session, u, src.ID, id.SessionNotOnOrAfter); err != nil { // slithub: BR-IAM-03-005
		ctx.ServerError("ssoenforce.BeginSSO", err) // slithub: BR-IAM-03-005
		return                                      // slithub: BR-IAM-03-005
	} // slithub: BR-IAM-03-005
	skip, _ := slithub_signin.IdPOnly(ctx, u, registry.KeyIdPOnlyTwoFactor) // slithub: BR-IAM-03-020 (false on an error: the local factor is asked)
	if !src.TwoFactorShouldSkip() && !skip {                                // slithub: BR-IAM-03-020
		has, err := auth.HasTwoFactorOrWebAuthn(ctx, u.ID)
		if err != nil {
			ctx.ServerError("HasTwoFactorOrWebAuthn", err)
			return
		}
		if has {
			handleTwoFactorRequired(ctx, u, false, nil)
			return
		}
	}
	handleSignIn(ctx, u, false)
}
