// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	slithub_hostkey "gitea.dev/services/slithub/hostkey"
)

// ListSSHHostKeys lists the host keys of the built-in SSH server
func ListSSHHostKeys(ctx *context.APIContext) {
	// swagger:operation GET /admin/ssh_host_keys admin adminListSSHHostKeys
	// ---
	// summary: List the host key fingerprints of the built-in SSH server
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSHHostKeys"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	keys, err := slithub_hostkey.List(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, keys)
}

// RotateSSHHostKeys regenerates every host key of the built-in SSH server
func RotateSSHHostKeys(ctx *context.APIContext) {
	// swagger:operation POST /admin/ssh_host_keys/rotate admin adminRotateSSHHostKeys
	// ---
	// summary: Rotate all host keys of the built-in SSH server
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSHHostKeys"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/conflict"
	keys, err := slithub_hostkey.Rotate(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, keys)
}
