// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package userclass

import (
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

func TestEmailExcluded(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.SlithubRestrictedEmailExcludeRegex, "")()
	assert.False(t, EmailExcluded("a@internal.example.com"))

	setting.Service.SlithubRestrictedEmailExcludeRegex = `.*@internal\.example\.com`
	assert.True(t, EmailExcluded("a@internal.example.com"))
	assert.False(t, EmailExcluded("a@other.example.com"))

	setting.Service.SlithubRestrictedEmailExcludeRegex = "(["
	assert.False(t, EmailExcluded("a@internal.example.com"))
}

func TestEmailExcludedAnchored(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.SlithubRestrictedEmailExcludeRegex, `.*@corp\.example`)()
	assert.True(t, EmailExcluded("x@corp.example"))
	assert.False(t, EmailExcluded("x@corp.example.attacker.net"))

	setting.Service.SlithubRestrictedEmailExcludeRegex = `@corp\.example`
	assert.False(t, EmailExcluded("x@corp.example"), "an unanchored fragment matches nothing")

	setting.Service.SlithubRestrictedEmailExcludeRegex = `.*@corp\.example`
	assert.False(t, CreationExcluded("x@corp.example", false, false), "address not activated")
	assert.False(t, CreationExcluded("x@corp.example", true, true), "explicit restriction wins")
	assert.True(t, CreationExcluded("x@corp.example", true, false))
}
