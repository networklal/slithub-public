// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package limit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

type refusal struct{}

func (refusal) Error() string             { return "rate limit: rule ratelimit.issue_create: too many requests" }
func (refusal) RefusalStatus() int        { return http.StatusTooManyRequests }
func (refusal) RetryAfterSeconds() string { return "7" }

func TestPrepare(t *testing.T) {
	h := http.Header{}
	_, _, ok := Prepare(h, errors.New("other"))
	assert.False(t, ok)
	_, _, ok = Prepare(h, nil)
	assert.False(t, ok)
	assert.Empty(t, h.Get("Retry-After"))

	status, msg, ok := Prepare(h, fmt.Errorf("wrapped: %w", refusal{}))
	assert.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Contains(t, msg, "rule ratelimit.issue_create")
	assert.Equal(t, "7", h.Get("Retry-After"))
}

type noRetry struct{ refusal } // slithub: BR-COLLAB-02-001

func (noRetry) RetryAfterSeconds() string { return "" } // slithub: BR-COLLAB-02-001

func TestPrepareEmptyRetryAfter(t *testing.T) { // slithub: BR-COLLAB-02-001
	h := http.Header{}
	_, _, ok := Prepare(h, noRetry{})
	assert.True(t, ok)
	assert.NotContains(t, h, "Retry-After")
}

func TestCount(t *testing.T) {
	old := counter
	defer func() { counter = old }()
	counter = nil
	assert.NoError(t, CountIssue(t.Context(), 1), "no counter")

	var got [][]string
	SetCounter(func(_ context.Context, userID int64, actions ...string) error {
		got = append(got, actions)
		return nil
	})
	assert.NoError(t, CountIssue(t.Context(), 0), "system users are not counted")
	assert.Empty(t, got)
	_ = CountIssue(t.Context(), 2)
	_ = CountContent(t.Context(), 2)
	_ = CountRepo(t.Context(), 2, false)
	_ = CountRepo(t.Context(), 2, true)
	_ = Count(t.Context(), 2, ActionGroupCreate)
	assert.Equal(t, [][]string{
		{ActionIssueCreate, ActionContentCreate, ActionContentHour},
		{ActionContentCreate, ActionContentHour},
		{ActionRepoCreate}, {ActionRepoImport}, {ActionGroupCreate},
	}, got)
}

func TestCountWithoutCounter(t *testing.T) {
	old := counter
	SetCounter(nil)
	t.Cleanup(func() { SetCounter(old) })
	assert.False(t, Installed())
	assert.NoError(t, Count(context.Background(), 7, ActionIssueCreate))
	assert.NoError(t, CountIssue(context.Background(), 7))
}
