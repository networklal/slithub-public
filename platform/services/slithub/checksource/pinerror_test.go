// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checksource

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

func TestPinError(t *testing.T) {
	ctx, resp := contexttest.MockAPIContext(t, "user2/repo1/branch_protections")
	PinError(ctx, fmt.Errorf("wrapped: %w", &InvalidError{Reason: "unknown source"}))
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "status_check_source: unknown source")

	ctx, resp = contexttest.MockAPIContext(t, "user2/repo1/branch_protections")
	PinError(ctx, errors.New("db down"))
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
}
