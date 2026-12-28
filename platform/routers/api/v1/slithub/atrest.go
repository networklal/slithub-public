// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	slithub_atrest "gitea.dev/services/slithub/atrest"
)

// GetEncryptionAtRest returns the encryption-at-rest attestation (NFR-014, AR-05)
func GetEncryptionAtRest(ctx *context.APIContext) {
	// swagger:operation GET /admin/encryption_at_rest admin adminGetEncryptionAtRest
	// ---
	// summary: Get the operator's encryption-at-rest attestation of the host disks
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubEncryptionAtRest"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	ctx.JSON(http.StatusOK, slithub_atrest.Status(ctx))
}
