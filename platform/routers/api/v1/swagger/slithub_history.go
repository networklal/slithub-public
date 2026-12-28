// slithub: BR-REPO-02-051
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-02-051

import (
	api "gitea.dev/modules/structs"
)

// SlithubCompare
// swagger:response SlithubCompare
type swaggerResponseSlithubCompare struct {
	// in:body
	Body api.SlithubCompare `json:"body"`
}

// SlithubContributorList
// swagger:response SlithubContributorList
type swaggerResponseSlithubContributorList struct {
	// in:body
	Body []api.SlithubContributor `json:"body"`
}

// SlithubChangelog
// swagger:response SlithubChangelog
type swaggerResponseSlithubChangelog struct {
	// in:body
	Body api.SlithubChangelog `json:"body"`
}

// SlithubBlame
// swagger:response SlithubBlame
type swaggerResponseSlithubBlame struct {
	// in:body
	Body api.SlithubBlame `json:"body"`
}

// SlithubCommitDiscussionList
// swagger:response SlithubCommitDiscussionList
type swaggerResponseSlithubCommitDiscussionList struct {
	// in:body
	Body []api.SlithubCommitDiscussion `json:"body"`
}

// swagger:parameters slithubHistoryParameterBodies
type swaggerSlithubHistoryParameterBodies struct {
	// in:body
	SlithubCherryPickOptions api.SlithubCherryPickOptions
}
