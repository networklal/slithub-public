// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner_test

import (
	"context"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	actions_service "gitea.dev/services/actions"
)

// TestMain sits in the external package so that it can start the actions job emitter queue, which the stop and
// cancel paths push to; the internal tests of package runner run under it too.
func TestMain(m *testing.M) {
	unittest.MainTest(m, &unittest.TestOptions{
		SetUp: func() error {
			setting.LoadQueueSettings()
			setting.Actions.Enabled = true
			return actions_service.Init(context.Background())
		},
	})
}
