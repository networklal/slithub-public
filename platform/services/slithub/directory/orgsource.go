// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory

import (
	"context"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/modules/optional"
	"gitea.dev/services/audit"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// DeactivateOrgSAMLSources switches off every active SAML source whose OrgID is orgID and records auth_source_update
// for each in the caller's transaction (X11-22, BR-ORG-01-001, R8). The name org-<id> is a label only: an instance
// source of that name with OrgID 0 stays active.
func DeactivateOrgSAMLSources(ctx context.Context, orgID int64) error {
	sources, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{IsActive: optional.Some(true), LoginType: auth.SAML})
	if err != nil {
		return err
	}
	for _, src := range sources {
		if c, ok := src.Cfg.(*saml_source.Source); !ok || c.OrgID != orgID {
			continue
		}
		if err := slithub_directory_model.DeactivateSource(ctx, src.ID); err != nil {
			return err
		}
		if err := slithub_audit.RecordTxWith(ctx, adminflag.Doer(ctx), ActionAuthSourceUpdate, audit.ScopeSystem(),
			map[string]any{"is_active": true}, map[string]any{"is_active": false}, map[string]any{"auth_source": src.Name}); err != nil {
			return err
		}
	}
	return nil
}
