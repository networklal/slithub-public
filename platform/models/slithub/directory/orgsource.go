// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory

import (
	"context"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
)

// DeactivateSource switches off the authentication source id. The purge of an organisation finds its SAML source by
// OrgID in services/slithub/directory and calls this inside its transaction (X10-11, X11-22, BR-IAM-03-002).
func DeactivateSource(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("is_active").Update(&auth.Source{IsActive: false})
	return err
}
