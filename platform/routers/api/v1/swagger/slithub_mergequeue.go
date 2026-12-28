// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-CR-05-019

import api "gitea.dev/modules/structs"

// SlithubMergeQueueBranch
// swagger:response SlithubMergeQueueBranch
type swaggerResponseSlithubMergeQueueBranch struct {
	// in:body
	Body api.SlithubMergeQueueBranch `json:"body"`
}

// SlithubMergeQueueBranchList
// swagger:response SlithubMergeQueueBranchList
type swaggerResponseSlithubMergeQueueBranchList struct {
	// in:body
	Body []api.SlithubMergeQueueBranch `json:"body"`
}

// SlithubMergeQueueEntry
// swagger:response SlithubMergeQueueEntry
type swaggerResponseSlithubMergeQueueEntry struct {
	// in:body
	Body api.SlithubMergeQueueEntry `json:"body"`
}

// SlithubMergeQueueEntryList
// swagger:response SlithubMergeQueueEntryList
type swaggerResponseSlithubMergeQueueEntryList struct {
	// in:body
	Body []api.SlithubMergeQueueEntry `json:"body"`
}

// swagger:parameters slithubEnableMergeQueue
type swaggerSlithubMergeQueueBranchOption struct {
	// in:body
	Body api.SlithubMergeQueueBranchOption
}
