// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-05-015

import "time"

// SlithubOAuthAccessRequestOption files a member request for an OAuth application approval (contract S42 section 5)
type SlithubOAuthAccessRequestOption struct {
	// required: true
	AppID  int64  `json:"app_id" binding:"Required"`
	Reason string `json:"reason" binding:"MaxSize(255)"`
}

// SlithubOAuthAccessRequest is a request filed by a member
type SlithubOAuthAccessRequest struct {
	Requester string `json:"requester"`
	Reason    string `json:"reason"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
}

// SlithubOAuthAccessEntry is one OAuth application of the approval queue of an organisation
type SlithubOAuthAccessEntry struct {
	AppID    int64                        `json:"app_id"`
	Name     string                       `json:"name"`
	Owner    string                       `json:"owner"`
	Members  int64                        `json:"members"`
	State    string                       `json:"state"`
	Requests []*SlithubOAuthAccessRequest `json:"requests"`
}
