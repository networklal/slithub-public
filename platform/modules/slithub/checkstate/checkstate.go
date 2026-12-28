// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package checkstate is the state model of a check or commit status (BR-CR-06-002): the 13 accepted values, which
// of them are completed, which pass a required check and which fail. It works on strings and imports only the
// standard library, so that modules/commitstatus can import it.
package checkstate

import "errors"

// MaxLen is the width of the commit_status.state column (migration v46); the longest value is 15 characters.
const MaxLen = 20

// ErrInvalid is the 422 message of a status post with a state outside the model (R6: names the rule).
var ErrInvalid = errors.New("state: rule commit_status_state: use one of queued, in_progress, pending, success, failure, neutral, skipped, cancelled, timed_out, action_required, stale, error, warning")

var (
	// lifecycle states: not completed yet (RC-2)
	unfinished = map[string]bool{"queued": true, "in_progress": true, "pending": true}
	// conclusions that pass a required check (BR-CR-06-002 Rule 2)
	passing = map[string]bool{"success": true, "neutral": true, "skipped": true}
	// conclusions that block (RC-4)
	failing = map[string]bool{"failure": true, "error": true, "warning": true, "cancelled": true, "timed_out": true, "action_required": true, "stale": true}
)

// Valid reports whether s is one of the 13 accepted values.
func Valid(s string) bool { return unfinished[s] || passing[s] || failing[s] }

// Completed reports whether s is a conclusion (a valid value that is not queued, in_progress or pending).
func Completed(s string) bool { return passing[s] || failing[s] }

// Passing reports whether s counts as passing for a required check: success, neutral or skipped.
func Passing(s string) bool { return passing[s] }

// Failing reports whether s is a completed value that does not pass.
func Failing(s string) bool { return failing[s] }
