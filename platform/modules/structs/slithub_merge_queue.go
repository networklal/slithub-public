// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-CR-05-019

import (
	"time"

	"gitea.dev/modules/json"
)

// SlithubMergeQueuePayload is the payload of the merge_queue event (BR-CR-05-020).
type SlithubMergeQueuePayload struct {
	Action      string       `json:"action"`
	Number      int64        `json:"number"`
	PullRequest *PullRequest `json:"pull_request"`
	QueueBranch string       `json:"queue_branch"`
	HeadSHA     string       `json:"head_sha"`
	BaseRef     string       `json:"base_ref"`
	Repository  *Repository  `json:"repository"`
	Sender      *User        `json:"sender"`
}

// JSONPayload implements Payloader
func (p *SlithubMergeQueuePayload) JSONPayload() ([]byte, error) {
	return json.MarshalIndent(p, "", "  ")
}

// SlithubMergeQueueBranchOption enables a merge queue.
type SlithubMergeQueueBranchOption struct {
	// required: true
	Branch string `json:"branch" binding:"Required;MaxSize(255)"`
}

// SlithubMergeQueueBranch is a target branch with a merge queue.
// swagger:model
type SlithubMergeQueueBranch struct {
	ID     int64  `json:"id"`
	Branch string `json:"branch"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}

// SlithubMergeQueueUser is the user who added a request.
type SlithubMergeQueueUser struct {
	Login string `json:"login"`
}

// SlithubMergeQueueEntry is one request in a merge queue.
// swagger:model
type SlithubMergeQueueEntry struct {
	Position int    `json:"position"`
	Index    int64  `json:"index"`
	Title    string `json:"title"`
	// pending, success, failure or blocked while queued; merged, dropped or removed afterwards
	State         string                 `json:"state"`
	Cause         string                 `json:"cause"`
	Reason        string                 `json:"reason"`
	HeadSHA       string                 `json:"head_sha"`
	QueueBranch   string                 `json:"queue_branch"`
	QueueCommitID string                 `json:"queue_commit_id"`
	AddedBy       *SlithubMergeQueueUser `json:"added_by"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated_at"`
}
