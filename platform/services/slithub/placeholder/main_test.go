// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m, &unittest.TestOptions{SetUp: func() error {
		setting.Service.NoReplyAddress = "noreply.example.com" // the unit test settings leave it empty
		return nil
	}})
}
