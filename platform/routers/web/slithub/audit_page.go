// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/context"
)

// AdminAuditData tells the admin audit page whether Git event collection is on for the instance (contract X16c 4.8,
// BR-GOV-02-009); read on every request (R9).
func AdminAuditData(ctx *context.Context) {
	ctx.Data["SlithubGitEventsOn"] = registry.Bool(registry.KeyAuditGitEvents, registry.Scope{Kind: registry.ScopeInstance})
}
