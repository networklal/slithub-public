// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml

import (
	"context"
	"strconv"
	"strings"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	user_service "gitea.dev/services/user"
)

// SyncAdmin sets the site administrator flag of a user that an instance-level SAML source manages from the
// "administrator" attribute (contract W18-IAM03 D2, RD-7, BR-IAM-03-001 Rule 6). It changes nothing while the switch
// saml.block_admin_sync is on (default), for an organisation source, for an account the source does not manage, and for
// a value that is not a boolean. It runs outside any transaction: the administrator lock is the first lock taken.
func SyncAdmin(ctx context.Context, source *auth.Source, u *user_model.User, value string) error {
	cfg := Cfg(source)
	if cfg == nil || cfg.OrgID != 0 || !isManaged(u, source) || registry.Bool(registry.KeySAMLBlockAdminSync, instance) {
		return nil
	}
	admin, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return nil
	}
	// the Ghost user is the actor of an assertion-made change, also while u is signed in at the ACS (RD-8)
	return user_service.UpdateUser(audit.WithDoer(ctx, user_model.NewGhostUser()), u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromSync(admin)})
}
