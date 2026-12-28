// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

// DateRange reads the date syntax of the date qualifiers into from <= t < to (SR-22), for the commit search.
func DateRange(expr string) (from, to int64, ok bool) { return parseDate(expr) }
