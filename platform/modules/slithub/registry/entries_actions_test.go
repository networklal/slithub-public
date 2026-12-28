// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActionsEntries(t *testing.T) {
	inst := []ScopeKind{ScopeInstance}
	instOrg := []ScopeKind{ScopeInstance, ScopeOrg}
	cases := []struct {
		key            string
		def            any
		minV, maxV     int64
		scopes         []ScopeKind
		lock, adminOne bool
	}{
		{KeyActionsRunnerRegistrationEnabled, false, 0, 0, instOrg, true, true},
		{KeyActionsAllowPersistentRunners, false, 0, 0, inst, false, true},
		{KeyActionsRunnerAuthTokens, false, 0, 0, inst, false, true},
		{KeyActionsSecretsUnprotectedRefs, false, 0, 0, allScopes, true, false},
		{KeyActionsMaxRunningTasks, int64(2), 1, 64, inst, false, true},
		{KeyActionsJobTimeoutMinutes, int64(360), 1, 7200, inst, false, true},
		{KeyActionsRunTimeoutDays, int64(35), 1, 3650, inst, false, true},
		{KeyActionsMaxLogSizeMB, int64(50), 1, 1024, inst, false, true},
		{KeyActionsLogRetentionDays, int64(0), 0, 3650, inst, false, true},
		{KeyActionsMaxJobsPerRun, int64(256), 1, 256, inst, false, true},
		{KeyActionsMaxWorkflowKB, int64(500), 1, 10240, inst, false, true},
		{KeyActionsMaxArtifactMB, int64(1024), 1, 10240, inst, false, true},
		{KeyActionsPipelineVariablesRole, "write", 0, 0, allScopes, true, false},
		{KeyActionsExecutionPolicy, "all", 0, 0, instOrg, true, false},
		{KeyActionsAllowedActions, "", 0, 0, instOrg, true, false},
	}
	assert.Len(t, cases, 15)
	for _, c := range cases {
		e, ok := Lookup(c.key)
		require.True(t, ok, c.key)
		assert.Len(t, strings.Split(c.key, "."), 2, c.key)
		assert.Equal(t, c.def, e.Default(), c.key)
		assert.Equal(t, c.minV, e.Min, c.key)
		assert.Equal(t, c.maxV, e.Max, c.key)
		assert.Equal(t, c.scopes, e.Scopes, c.key)
		assert.Equal(t, c.lock, e.Lockable, c.key)
		assert.Equal(t, c.adminOne, e.AdminOnly, c.key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, c.key)
	}
	e, _ := Lookup(KeyActionsPipelineVariablesRole)
	for _, v := range []string{"write", "admin", "owner", "nobody"} {
		_, err := Validate(e, ScopeOrg, v)
		assert.NoError(t, err, v)
	}
	_, err := Validate(e, ScopeInstance, "maintainer")
	assert.ErrorContains(t, err, "rule pipeline_variables_role")
	_, err = Validate(e, ScopeRepo, "owner")
	assert.NoError(t, err)
	e, _ = Lookup(KeyActionsExecutionPolicy)
	_, err = Validate(e, ScopeOrg, "sometimes")
	assert.ErrorContains(t, err, "rule enum")
	e, _ = Lookup(KeyActionsAllowedActions)
	_, err = Validate(e, ScopeOrg, "actions/checkout@*\n\nmy-org/*\n")
	assert.NoError(t, err)
	_, err = Validate(e, ScopeOrg, "actions/[checkout")
	assert.ErrorContains(t, err, "rule allowed_actions")
	e, _ = Lookup(KeyActionsMaxJobsPerRun)
	_, err = Validate(e, ScopeInstance, int64(257))
	assert.Error(t, err)
}

// TestAllowedActionsBound (X12-13, BR-ORG-03-008 #2): the allow list holds at most maxAllowedActionLines patterns and
// maxAllowedActionBytes bytes.
func TestAllowedActionsBound(t *testing.T) {
	e, _ := Lookup(KeyActionsAllowedActions)
	_, err := Validate(e, ScopeOrg, strings.Repeat("a/b@*\n", 200))
	assert.NoError(t, err)
	_, err = Validate(e, ScopeOrg, strings.Repeat("a/b@*\n", 201))
	assert.ErrorContains(t, err, "rule allowed_actions_size")
	_, err = Validate(e, ScopeOrg, strings.Repeat("a", 8193))
	assert.ErrorContains(t, err, "rule allowed_actions_size")
}
