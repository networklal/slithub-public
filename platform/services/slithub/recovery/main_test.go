// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package recovery

import (
	"testing"

	"gitea.dev/models/unittest"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
	_ "gitea.dev/services/auth/source/db" // the local source of GetSourceByID(0)
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}
