// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-IAM-05-001

import (
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJobTokenPrefixAndOldFormat(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	task := &ActionTask{JobID: 990001, Status: StatusRunning}
	task.GenerateAndFillToken()
	assert.True(t, strings.HasPrefix(task.Token, "sljob_"))
	require.NoError(t, db.Insert(t.Context(), task))
	found, err := GetRunningTaskByToken(t.Context(), task.Token)
	require.NoError(t, err)
	assert.Equal(t, task.ID, found.ID)

	const old = "fedcba9876543210fedcba9876543210fedcba98"
	oldTask := &ActionTask{JobID: 990002, Status: StatusRunning, TokenSalt: "saltsalt12", TokenLastEight: old[len(old)-8:]}
	oldTask.TokenHash = auth_model.HashToken(old, oldTask.TokenSalt)
	require.NoError(t, db.Insert(t.Context(), oldTask))
	found, err = GetRunningTaskByToken(t.Context(), old)
	require.NoError(t, err)
	assert.Equal(t, oldTask.ID, found.ID)

	_, err = GetRunningTaskByToken(t.Context(), "slrt_"+old)
	assert.Error(t, err)

	r := &ActionRunner{}
	r.GenerateAndFillToken()
	assert.True(t, strings.HasPrefix(r.Token, "slrt_"))
	rt, err := NewRunnerToken(t.Context(), 0, 0)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(rt.Token, "slrrt_"))
}
