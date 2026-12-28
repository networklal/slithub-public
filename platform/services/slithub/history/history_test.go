// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history

import (
	"testing"
	"time"

	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithub: BR-REPO-02-040
func TestParseRange(t *testing.T) {
	since, until, err := ParseRange("2020-03-02", "2020-03-02")
	require.NoError(t, err)
	assert.Equal(t, "2020-03-02T00:00:00Z", since)
	assert.Equal(t, "2020-03-02T23:59:59Z", until)

	since, until, err = ParseRange("2020-03-02", "")
	require.NoError(t, err)
	assert.Equal(t, "2020-03-02T00:00:00Z", since)
	assert.Empty(t, until)

	since, until, err = ParseRange("", "")
	require.NoError(t, err)
	assert.Empty(t, since+until)

	for _, bad := range []string{"2020-13-45", "2020-02-30", "2020-03-02T10:00:00Z", "yesterday", "2020-3-2"} {
		_, _, err = ParseRange(bad, "")
		assert.Equal(t, ErrBadDate{Param: "committed-after"}, err, bad)
		_, _, err = ParseRange("", bad)
		assert.Equal(t, ErrBadDate{Param: "committed-before"}, err, bad)
	}
	assert.Contains(t, ErrBadDate{Param: "committed-before"}.Error(), "committed-before must be a date in the form YYYY-MM-DD")

	_, _, err = ParseRange("2021-01-01", "2020-01-01") // after later than before: not an error
	assert.NoError(t, err)
}

// slithub: BR-REPO-02-040
func TestDays(t *testing.T) {
	mk := func(id string, when time.Time) *git.Commit {
		return &git.Commit{ID: git.MustIDFromString(id), Committer: &git.Signature{When: when}}
	}
	id := func(c string) string {
		return c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c + c
	}
	plus5 := time.FixedZone("p5", 5*3600)
	commits := []*git.Commit{
		mk(id("a"), time.Date(2020, 3, 3, 1, 30, 0, 0, plus5)), // 2020-03-02 20:30 UTC
		mk(id("b"), time.Date(2020, 3, 2, 10, 0, 0, 0, time.UTC)),
		mk(id("c"), time.Date(2020, 3, 1, 15, 0, 0, 0, time.UTC)),
		mk(id("d"), time.Date(2020, 3, 1, 10, 0, 0, 0, time.UTC)),
	}
	d := Days(commits)
	assert.Equal(t, "2020-03-02", d[id("a")].Start)
	assert.Equal(t, "20:30 UTC", d[id("a")].Clock)
	assert.Equal(t, "2020-03-02T20:30:00Z", d[id("a")].Datetime)
	assert.Empty(t, d[id("b")].Start) // same UTC day as a
	assert.Equal(t, "2020-03-01", d[id("c")].Start)
	assert.Empty(t, d[id("d")].Start)

	d = Days(commits[3:]) // the first commit of a page always starts a day
	assert.Equal(t, "2020-03-01", d[id("d")].Start)
}

// slithub: BR-REPO-02-010
func TestIsTextBytes(t *testing.T) {
	assert.True(t, IsTextBytes([]byte("hello\nworld\n")))
	assert.False(t, IsTextBytes([]byte{0, 1, 2, 0, 255}))
	assert.True(t, IsTextBytes(nil))
}
