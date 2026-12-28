// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory

import (
	"context"
	"sort"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
)

// LDAPSourceNames lists, sorted, the names of the active LDAP and DLDAP sources that pass SigninAllowed, for the
// sign-in page (contract S35 D10).
func LDAPSourceNames(ctx context.Context) []string {
	srcs, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{IsActive: optional.Some(true)})
	if err != nil {
		log.Error("directory: list LDAP sources: %v", err)
		return nil
	}
	var out []string
	for _, s := range srcs {
		if (s.Type == auth.LDAP || s.Type == auth.DLDAP) && SigninAllowed(ctx, s) {
			out = append(out, s.Name)
		}
	}
	sort.Strings(out)
	return out
}
