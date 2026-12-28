// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql

import (
	"net/http"

	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/context"
)

// refuseRestrictedToken refuses a token with a restriction row (fine-grained, project, group) and a token of a user
// whose managing level disabled tokens: GraphQL has no target assignment (contract S26 section 2, BR-IAM-05-003).
func refuseRestrictedToken(ctx *context.APIContext, doer *user_model.User) bool {
	id, checked := tokenscope.CheckedCredential(ctx.Data)
	if !checked {
		return false
	}
	if id == 0 { // an OAuth2 grant has no restriction row (adv[7])
		if err := tokenscope.ManagedError(ctx, doer); err != nil {
			writeError(ctx, http.StatusForbidden, codeForbidden, err.Error())
			return true
		}
		return false
	}
	r, err := tokenscope.GetRestriction(ctx, id)
	if err != nil {
		log.Error("graphql restriction %d: %v", id, err)
		writeError(ctx, http.StatusForbidden, codeForbidden, "token: rule lookup: the token policy could not be read")
		return true
	}
	if r != nil {
		writeError(ctx, http.StatusForbidden, codeForbidden, "token: rule restriction: a restricted access token cannot use GraphQL")
		return true
	}
	if err := tokenscope.ManagedError(ctx, doer); err != nil {
		writeError(ctx, http.StatusForbidden, codeForbidden, err.Error())
		return true
	}
	return false
}
