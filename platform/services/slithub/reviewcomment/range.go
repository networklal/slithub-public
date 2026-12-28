// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package reviewcomment keeps code comments on their lines: ranges, anchors and the recheck on push (contract
// W18-CR03a D2 to D4, BR-CR-03-001). services/pull imports it, so it imports models and modules only.
package reviewcomment

import (
	"context"
	"errors"
	"fmt"

	"gitea.dev/modules/slithub/registry"
)

// ErrRangeInvalid is a range that is not a first line of the commented line.
var ErrRangeInvalid = errors.New("the selected line range is not valid")

// ErrRangeTooLong is a range above review.max_range_lines.
type ErrRangeTooLong struct{ Max int64 }

func (e ErrRangeTooLong) Error() string {
	return fmt.Sprintf("a line range may span at most %d lines", e.Max)
}

// ParseRange checks the first line a form sends against the signed commented line; 0 means a single line.
func ParseRange(line, start int64, isReply bool) (int64, error) {
	if start == 0 {
		return 0, nil
	}
	if start < 0 || isReply || line == 0 {
		return 0, ErrRangeInvalid
	}
	end := max(line, -line)
	switch {
	case start > end:
		return 0, ErrRangeInvalid
	case start == end:
		return 0, nil
	}
	if limit := registry.Int(registry.KeyReviewMaxRangeLines, registry.Scope{Kind: registry.ScopeInstance}); end-start+1 > limit {
		return 0, ErrRangeTooLong{Max: limit}
	}
	return start, nil
}

type startKey struct{}

// WithStart carries the checked range start to Record (web form only).
func WithStart(ctx context.Context, start int64) context.Context {
	return context.WithValue(ctx, startKey{}, start)
}

func startFrom(ctx context.Context) int64 {
	start, _ := ctx.Value(startKey{}).(int64)
	return start
}
