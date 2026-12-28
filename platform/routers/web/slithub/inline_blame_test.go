// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-REPO-02-010

import (
	"strings"
	"testing"
	"unicode/utf8"

	api "gitea.dev/modules/structs"
	slithub_history "gitea.dev/services/slithub/history"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInlineCells(t *testing.T) {
	rng := func(start, lines int, sha, msg, date string) *api.SlithubBlameRange {
		return &api.SlithubBlameRange{StartLine: start, Lines: lines, SHA: sha, Message: msg, AuthorName: "n", AuthoredDate: date}
	}
	ranges := []*api.SlithubBlameRange{
		rng(1, 1, "A", "s1\n\nbody", "2020-01-02T03:04:05Z"),
		rng(2, 1, "B", strings.Repeat("é", 2500), ""),
		rng(3, 3, "A", "s3", "not a date"),
	}
	got := cells(ranges, 6)
	require.Len(t, got, 6)
	for i, want := range []struct {
		sha   string
		start bool
	}{{"A", true}, {"B", true}, {"A", true}, {"A", false}, {"A", false}, {"", false}} {
		assert.Equal(t, want.sha, got[i].SHA, "cell %d", i)
		assert.Equal(t, want.start, got[i].Start, "cell %d", i)
	}
	assert.Equal(t, "n · s1", got[0].Title)
	assert.Equal(t, 2020, got[0].When.Year())
	assert.True(t, got[1].When.IsZero(), "empty date")
	assert.True(t, got[2].When.IsZero(), "invalid date")
	subject := strings.TrimPrefix(got[1].Title, "n · ")
	assert.LessOrEqual(t, len(subject), slithub_history.MaxBlameMessageBytes)
	assert.True(t, utf8.ValidString(subject))

	assert.Len(t, cells(ranges, 3), 3, "fewer lines than blame")
	assert.Equal(t, make([]Cell, 2), cells(nil, 2))
}
