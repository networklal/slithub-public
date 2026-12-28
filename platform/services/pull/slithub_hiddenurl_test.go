// slithub: BR-REPO-05-007
// SPDX-License-Identifier: MIT

package pull

import (
	"testing"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the merge box hides Actions URLs before it evaluates: a job skipped by its own condition keeps its result,
// a filtered-out workflow stays unmet (BR-REPO-05-007 Rule 2)
func TestRequiredContextsWithHiddenActionsURL(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// repo2 is private and the doer is not a member: its Actions URLs are hidden
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	row := func(url, description string) []*git_model.CommitStatus {
		return []*git_model.CommitStatus{{
			RepoID: repo.ID, CreatorID: user_model.ActionsUserID, Context: "ci", TargetURL: url,
			State: commitstatus.CommitStatusSkipped, Description: description,
		}}
	}

	ran := row(repo.Link()+"/actions/runs/1/jobs/1", "Skipped")
	git_model.CommitStatusesApplyDoerPermission(t.Context(), doer, ran)
	assert.Empty(t, ran[0].TargetURL)
	assert.False(t, ran[0].IsFilteredWorkflow())
	assert.Equal(t, commitstatus.CommitStatusSuccess, MergeRequiredContextsCommitStatus(ran, []string{"ci"}))

	for _, description := range []string{"Skipped", git_model.FilteredWorkflowDescription} {
		filtered := row("", description)
		git_model.CommitStatusesApplyDoerPermission(t.Context(), doer, filtered)
		assert.True(t, filtered[0].IsFilteredWorkflow())
		assert.Equal(t, commitstatus.CommitStatusPending, MergeRequiredContextsCommitStatus(filtered, []string{"ci"}))
	}
}
