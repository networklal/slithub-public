// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"testing"

	git_model "gitea.dev/models/git"
	"gitea.dev/modules/commitstatus"
	actions_service "gitea.dev/services/actions"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
)

func result(required []string, statuses ...string) *pull_service.SlithubCommitStatusResult {
	var list []*git_model.CommitStatus
	for i := 0; i < len(statuses); i += 2 {
		list = append(list, &git_model.CommitStatus{Context: statuses[i], State: commitstatus.CommitStatusState(statuses[i+1])})
	}
	return &pull_service.SlithubCommitStatusResult{State: pull_service.MergeRequiredContextsCommitStatus(list, required), Statuses: list, Required: required}
}

func TestCheckState(t *testing.T) {
	done, running := &actions_service.MergeQueueRuns{}, &actions_service.MergeQueueRuns{Unfinished: true, Contexts: []string{"ci/b"}}
	failed := &actions_service.MergeQueueRuns{NotPassed: []string{"mq.yml"}}
	cases := []struct {
		name   string
		res    *pull_service.SlithubCommitStatusResult
		runs   *actions_service.MergeQueueRuns
		state  string
		failed []string
	}{
		{"no rule, no status", result(nil), done, CheckPending, nil},
		{"one success", result(nil, "a", "success"), done, CheckSuccess, nil},
		{"success and skipped", result(nil, "a", "success", "b", "skipped"), done, CheckSuccess, nil},
		{"success and failure", result(nil, "a", "success", "b", "failure"), done, CheckFailure, []string{"b"}},
		{"warning", result(nil, "a", "warning"), done, CheckFailure, []string{"a"}},
		{"required glob", result([]string{"ci/*"}, "ci/a", "success"), done, CheckSuccess, nil},
		{"required missing but a job supplies it", result([]string{"ci/b"}, "ci/a", "success"), running, CheckPending, nil},
		{"untriggerable", result([]string{"ci/x"}, "ci/a", "success"), done, CheckBlocked, nil},
		{"unfinished run", result(nil, "a", "success"), running, CheckPending, nil},
		{"run not passed", result(nil, "a", "success"), failed, CheckFailure, []string{"mq.yml"}},
		{"failure and unfinished", result(nil, "a", "failure"), running, CheckFailure, []string{"a"}},
	}
	for _, c := range cases {
		state, cause, names := CheckState(c.res, c.runs)
		assert.Equal(t, c.state, state, c.name)
		assert.Equal(t, c.failed, names, c.name)
		assert.Equal(t, c.state == CheckBlocked, cause != "", c.name)
	}
}

func TestUntriggerable(t *testing.T) {
	runs := &actions_service.MergeQueueRuns{Contexts: []string{"mq / check (merge_queue)"}}
	assert.Empty(t, untriggerable(result([]string{"mq / *"}), runs))
	assert.Equal(t, "The required check \"ci/x\" cannot be triggered by the merge_queue event: no workflow runs it on queue branches.",
		untriggerable(result([]string{"ci/x"}), runs))
	assert.Empty(t, untriggerable(result([]string{"ci/x"}, "ci/x", "pending"), runs))
	assert.Empty(t, untriggerable(result([]string{"ci/x"}), &actions_service.MergeQueueRuns{Open: true}))
}
