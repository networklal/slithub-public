// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitevent

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// RecordSnippetHTTP records an HTTP operation on a snippet (contract W18-COLLAB03b D11, BR-GOV-02-009). A snippet
// belongs to no organisation or repository, so only the instance value of the switch applies; the scope is the owner.
// A failure is logged and counted, never refuses the operation.
func RecordSnippetHTTP(ctx context.Context, doer, owner *user_model.User, slug, service, credential string) {
	action, ok := actionOf(service)
	if !ok || doer == nil || !registry.Bool(registry.KeyAuditGitEvents, registry.Scope{Kind: registry.ScopeInstance}) {
		return
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, action,
			audit_model.EntityRef{Type: audit_model.ScopeUser, ID: owner.ID, Name: owner.Name}, nil, nil,
			map[string]any{"actor_type": httpActorType(doer, credential), "protocol": "http", "repository": "-/snippets/" + slug})
	})
	if err != nil {
		slithub_audit_model.WriteFailures.Inc()
		log.Error("slithub gitevent: record %s: %v", action, err)
	}
}
