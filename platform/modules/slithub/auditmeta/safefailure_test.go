// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditmeta

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

// codedErr is a database error as the PostgreSQL driver returns it.
type codedErr struct{ code string }

func (e codedErr) Error() string    { return "x17g-mark raw text of " + e.code }
func (e codedErr) SQLState() string { return e.code }

// TestSafeFailure (contract X17g 4.6, SEC-X17g, BR-IAM-03-015): only a marked context gets the line without raw data.
func TestSafeFailure(t *testing.T) {
	const line = "Error writing audit event action=user:name:update scope=user/7 to database: sqlstate_P0001"
	logged := func(call func()) []bool {
		lc, cancel := test.NewLogChecker(log.DEFAULT)
		defer cancel()
		lc.Filter(line, "Error writing audit event", "x17g-mark").StopMark("x17g-end")
		call()
		log.Error("x17g-end")
		found, stopped := lc.Check(5 * time.Second)
		assert.True(t, stopped)
		return found
	}
	failure := fmt.Errorf("outer: %w", codedErr{"P0001"})

	assert.Equal(t, []bool{false, false, false}, logged(func() {
		assert.False(t, LogSafeFailure(t.Context(), "user:name:update", "user", 7, failure))
	}), "without the mark the writer keeps its own line")
	assert.Equal(t, []bool{true, true, false}, logged(func() {
		assert.True(t, LogSafeFailure(WithSafeFailures(t.Context()), "user:name:update", "user", 7, failure))
	}))

	for _, c := range []struct {
		err  error
		want string
	}{
		{codedErr{"P0001"}, "sqlstate_P0001"},
		{failure, "sqlstate_P0001"},
		{codedErr{"23505"}, "sqlstate_23505"},
		{codedErr{""}, "other"},
		{codedErr{"2350"}, "other"},
		{codedErr{"235055"}, "other"},
		{codedErr{"p0001"}, "other"},
		{codedErr{"P0 01"}, "other"},
		{codedErr{"P00\n1"}, "other"},
		{codedErr{"P00\xc3\xa9"}, "other"}, // five bytes, not five characters of a code
		{errors.New("x17g-mark sqlstate_23505"), "other"},
		{nil, "other"},
	} {
		assert.Equal(t, c.want, FailureClass(c.err))
	}
}
