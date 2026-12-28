// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"html"
	"html/template"

	access_model "gitea.dev/models/perm/access"
	"gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
)

// ShareRefused writes the JSON error of a refused change to a fetch action; another error is a server error and its
// text is not sent.
func ShareRefused(ctx *context.Context, err error, lead string) {
	e, ok := slithub_invite.AsError(err)
	if !ok {
		ctx.ServerError("slithub share visibility", err)
		return
	}
	if msg, ok := shareRefusal(ctx, e, lead); ok {
		ctx.JSONError(msg)
	}
}

// ShareRefusedFlash answers a refused plain form with an error flash and a redirect and returns true; false when err is
// not a share refusal and the caller has to handle it. The id marks the refusal for the next page (share-refusal.ts): the
// sanitizer of flash messages drops classes and data attributes.
func ShareRefusedFlash(ctx *context.Context, err error, lead, redirect string) bool {
	e, ok := slithub_invite.AsError(err)
	if !ok {
		return false
	}
	if msg, ok := shareRefusal(ctx, e, lead); ok {
		ctx.Flash.Error(`<span id="slithub-share-refusal">` + msg + `</span>`)
		ctx.Redirect(redirect)
	}
	return true
}

// ProfileVisibilityRefused checks the own visibility change of the profile form before the form renames the user: the
// rename commits on its own, so a share refusal found after it would leave half of the form applied (BR-ORG-02-027
// Rule 4, SEC-X16b1). true: the refusal, or the server error of a failed check, is answered.
func ProfileVisibilityRefused(ctx *context.Context, v structs.VisibleType, redirect string) bool {
	err := slithub_invite.CheckGroupVisibilityChange(ctx, ctx.Doer, ctx.Doer, v)
	if err == nil {
		return false
	}
	if !ShareRefusedFlash(ctx, err, "slithub.share.refused_visibility", redirect) {
		ctx.ServerError("slithub share visibility", err)
	}
	return true
}

// shareRefusal answers a refused change of a shared project (BR-ORG-02-027 Rule 4, SEC-X16b1): a plain sentence
// (lead), the service message with its masked names, and where to remove the share. The link is given only to an
// administrator of that project. false: the permission lookup failed and the server error is already answered.
func shareRefusal(ctx *context.Context, e *slithub_invite.Error, lead string) (template.HTML, bool) {
	next := ctx.Locale.Tr("slithub.share.refused_ask")
	if e.Project != nil {
		p, err := access_model.GetDoerRepoPermission(ctx, e.Project, ctx.Doer)
		if err != nil {
			ctx.ServerError("slithub share visibility", err)
			return "", false
		}
		if p.IsAdmin() {
			next = template.HTML(`<a class="tw-inline-block tw-py-1 tw-underline" data-slithub-resolve href="`+html.EscapeString(e.Project.Link()+"/settings/groups")+`">`) +
				ctx.Locale.Tr("slithub.share.refused_manage", e.Project.FullName()) + "</a>"
		}
	}
	return template.HTML(`<strong data-slithub-refusal>`) + ctx.Locale.Tr(lead) + "</strong><br>" +
		template.HTML(html.EscapeString(e.Msg)) + "<br>" + next, true
}
