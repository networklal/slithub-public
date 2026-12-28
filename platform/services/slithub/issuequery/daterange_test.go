// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDateRange(t *testing.T) {
	const from, to = 981158400, 981244800 // 2001-02-03 UTC
	for expr, want := range map[string][2]int64{
		"2001-02-03": {from, to}, ">=2001-02-03": {from, math.MaxInt64}, ">2001-02-03": {to, math.MaxInt64},
		"<=2001-02-03": {math.MinInt64, to}, "<2001-02-03": {math.MinInt64, from}, "2001-02-03..*": {from, math.MaxInt64},
	} {
		f, e, ok := DateRange(expr)
		assert.True(t, ok, expr)
		assert.Equal(t, want, [2]int64{f, e}, expr)
	}
	_, _, ok := DateRange("notadate")
	assert.False(t, ok)
}
