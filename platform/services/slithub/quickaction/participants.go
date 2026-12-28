// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package quickaction

import (
	"slices"

	user_model "gitea.dev/models/user"
)

// WithAssignees appends to participants the assignees that are not in it yet (BR-CR-01-011 Rule 2).
func WithAssignees(participants, assignees []*user_model.User) []*user_model.User {
	for _, a := range assignees {
		if !slices.ContainsFunc(participants, func(p *user_model.User) bool { return p.ID == a.ID }) {
			participants = append(participants, a)
		}
	}
	return participants
}
