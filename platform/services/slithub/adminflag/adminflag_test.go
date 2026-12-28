// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag

import (
	"testing"

	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
)

func TestDoerWithoutSignedUserIsGhost(t *testing.T) {
	assert.Equal(t, user_model.GhostUserID, Doer(t.Context()).ID)
}
