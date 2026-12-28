// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress" // slithub: 0004
	"gitea.dev/modules/slithub/registry" // slithub: 0004

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m, &unittest.TestOptions{
		SetUp: func() error {
			setting.Webhook.AllowedHostList = "loopback:*"
			setting.LoadQueueSettings()
			registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestWebhook.Key(), Value: true}}) // slithub: 0004
			return Init()
		},
	})
}
