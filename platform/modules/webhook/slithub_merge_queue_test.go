// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMergeQueueInAllEvents(t *testing.T) {
	assert.Contains(t, AllEvents(), HookEventMergeQueue)
}
