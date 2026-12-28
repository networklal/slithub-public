// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_gitevent "gitea.dev/services/slithub/gitevent"
)

// RecordGitHTTP records an HTTP clone, fetch or push at the reference advertisement (contract S40 hook 8,
// BR-GOV-02-009); anonymous requests record nothing.
func RecordGitHTTP(ctx *context.Context, repo *repo_model.Repository, service string) {
	if ctx.Doer == nil {
		return
	}
	credential, _ := ctx.Data[middleware.ContextDataKeyAuthCredential].(string)
	slithub_gitevent.RecordHTTP(ctx, ctx.Doer, repo, service, credential)
}

// RecordSnippetGitHTTP records an HTTP clone, fetch or push of a snippet (contract W18-COLLAB03b D11).
func RecordSnippetGitHTTP(ctx *context.Context, owner *user_model.User, slug, service string) {
	credential, _ := ctx.Data[middleware.ContextDataKeyAuthCredential].(string)
	slithub_gitevent.RecordSnippetHTTP(ctx, ctx.Doer, owner, slug, service, credential)
}
