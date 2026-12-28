// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/slithub/credtype"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
)

// ListCredentialTypes serves the credential type catalogue (BR-IAM-05-001 #2, contract S39 section 4.3).
func ListCredentialTypes(ctx *context.APIContext) {
	// swagger:operation GET /credential_types miscellaneous listCredentialTypes
	// ---
	// summary: List the credential types with prefix, owner, uses and expiry
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubCredentialTypeList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	out := make([]*api.SlithubCredentialType, 0, len(credtype.Catalogue))
	for _, e := range credtype.Catalogue {
		uses := e.Uses
		if uses == nil {
			uses = []string{}
		}
		out = append(out, &api.SlithubCredentialType{
			Key: e.Key, Label: e.Label, Prefix: e.Prefix, Owner: e.Owner, Uses: uses, Expiry: e.Expiry, Format: e.Format, Issued: e.Issued,
		})
	}
	ctx.JSON(http.StatusOK, out)
}
