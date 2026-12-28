// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"net/http"
	"testing"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

// TestSCIMRespondErrFixedTexts (X11-23, S24 D6): upstream error texts go to the log, never into the response.
func TestSCIMRespondErrFixedTexts(t *testing.T) {
	ctx, resp := contexttest.MockAPIContext(t, "/api/v1/scim/v2/Users")
	respondErr(ctx, user_model.ErrUserAlreadyExist{Name: "secret-name"})
	assert.Equal(t, http.StatusConflict, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule unique")
	assert.NotContains(t, resp.Body.String(), "secret-name")

	ctx, resp = contexttest.MockAPIContext(t, "/api/v1/scim/v2/Users")
	respondErr(ctx, util.NewInvalidArgumentErrorf("raw text x"))
	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.NotContains(t, resp.Body.String(), "raw text x")
}
