// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapproval_test

import (
	"testing"

	"gitea.dev/models/unittest"

	_ "gitea.dev/models"
	_ "gitea.dev/models/auth"
	_ "gitea.dev/models/organization"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}
