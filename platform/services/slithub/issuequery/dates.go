// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"math"
	"strings"
	"time"

	"xorm.io/builder"
)

// parseInstant gives the half-open span of a date (its UTC day) or of an RFC 3339 date-time (its second).
func parseInstant(s string) (from, to int64, ok bool) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.Unix(), t.AddDate(0, 0, 1).Unix(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix(), t.Unix() + 1, true
	}
	return 0, 0, false
}

// parseDate reads >v, >=v, <v, <=v, v, a..b, a..* and *..b into from <= t < to; math.MinInt64 and math.MaxInt64
// are open ends (SR-22).
func parseDate(value string) (from, to int64, ok bool) {
	from, to = math.MinInt64, math.MaxInt64
	for _, op := range []string{">=", "<=", ">", "<"} {
		rest, found := strings.CutPrefix(value, op)
		if !found {
			continue
		}
		f, t, ok := parseInstant(rest)
		switch op {
		case ">=":
			return f, to, ok
		case "<=":
			return from, t, ok
		case ">":
			return t, to, ok
		}
		return from, f, ok
	}
	a, b, isRange := strings.Cut(value, "..")
	if !isRange {
		return parseInstant(value)
	}
	if a == "*" && b == "*" {
		return 0, 0, false
	}
	if a != "*" {
		f, _, ok := parseInstant(a)
		if !ok {
			return 0, 0, false
		}
		from = f
	}
	if b != "*" {
		_, t, ok := parseInstant(b)
		if !ok {
			return 0, 0, false
		}
		to = t
	}
	return from, to, true
}

// dateTokenCond filters by one date token; an unreadable value matches nothing (SR-23).
func dateTokenCond(t token) builder.Cond {
	from, to, ok := parseDate(t.value)
	if !ok {
		return never()
	}
	column := map[string]string{"created": "issue.created_unix", "updated": "issue.updated_unix", "closed": "issue.closed_unix", "merged": "merged_unix"}[t.key]
	span := builder.NewCond()
	if from != math.MinInt64 {
		span = span.And(builder.Gte{column: from})
	}
	if to != math.MaxInt64 {
		span = span.And(builder.Lt{column: to})
	}
	switch t.key {
	case "closed":
		return span.And(builder.Eq{"issue.is_closed": true})
	case "merged":
		return builder.In("issue.id", builder.Select("issue_id").From("pull_request").Where(span.And(builder.Eq{"has_merged": true})))
	}
	return span
}
