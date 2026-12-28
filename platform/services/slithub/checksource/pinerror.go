// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checksource

import (
	"errors"
	"net/http"

	"gitea.dev/services/context"
)

// PinError answers a refused pin with 422 and its reason, any other error with 500 (BR-REPO-05-007, D3).
func PinError(ctx *context.APIContext, err error) {
	var invalid *InvalidError
	if errors.As(err, &invalid) {
		ctx.APIError(http.StatusUnprocessableEntity, invalid.Error())
		return
	}
	ctx.APIErrorInternal(err)
}
