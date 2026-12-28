// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	_ "gitea.dev/models/slithub/runner" // slithub_runner_auth, cleaned at erasure/cleaner.go:51; linked so the table exists in the test database
	"gitea.dev/models/unittest"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}
