// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditfilter

import (
	"errors"
	"html/template"
	"strconv"
	"strings"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
)

const tokenCredentialPrefix = "access-token:"

// CredentialNames maps each access-token credential of evs to its chip text (contract X16c 4.4, BR-GOV-02-004): "via
// access token <name>" for a token of the viewer, else "via access token", each followed by the S39 type label of the
// stored value (" (slpat_)", BR-IAM-05-001 #4). Other credential kinds are left out, so the page keeps their stored text.
func CredentialNames(ctx *context.Context, evs []*audit_model.Event) {
	names := map[string]template.HTML{}
	for _, ev := range evs {
		c := ev.ActorCredential
		if _, done := names[c]; done || !strings.HasPrefix(c, tokenCredentialPrefix) {
			continue
		}
		digits, label, _ := strings.Cut(strings.TrimPrefix(c, tokenCredentialPrefix), " ") // S39 appends " (slpat_)"
		if label != "" {
			label = " " + template.HTMLEscapeString(label)
		}
		names[c] = ctx.Tr("slithub.audit.via_token") + template.HTML(label)
		if ctx.Doer == nil {
			continue
		}
		id, err := strconv.ParseInt(digits, 10, 64)
		if err != nil {
			continue
		}
		t, err := auth_model.GetAccessTokenByID(ctx, id, ctx.Doer.ID)
		switch {
		case err == nil:
			names[c] = ctx.Tr("slithub.audit.via_token_named", t.Name) + template.HTML(label)
		case !errors.Is(err, util.ErrNotExist):
			log.Warn("slithub audit: token %d of user %d: %v", id, ctx.Doer.ID, err)
		}
	}
	ctx.Data["SlithubAuditCredentialNames"] = names
}
