// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git // slithub: BR-REPO-05-007

import (
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus"
)

// FilteredWorkflowDescription marks the status of a required check whose workflow a filter left out.
const FilteredWorkflowDescription = "Not run: left out by the workflow's filter"

// IsFilteredWorkflow reports a status the product posted for a workflow that never ran; such a row satisfies no
// required check (BR-REPO-05-007 Rule 2). "Skipped" without a target URL is how rows were posted before this rule;
// a job skipped by its own condition has a target URL, which CommitStatusesApplyDoerPermission may have hidden.
func (s *CommitStatus) IsFilteredWorkflow() bool {
	return s.CreatorID == user_model.ActionsUserID && s.TargetURL == "" && !s.urlHidden &&
		(s.Description == FilteredWorkflowDescription || (s.State == commitstatus.CommitStatusSkipped && s.Description == "Skipped"))
}
