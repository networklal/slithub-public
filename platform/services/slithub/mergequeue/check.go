// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"slices"
	"strings"

	"gitea.dev/modules/glob"
	"gitea.dev/modules/log"
	actions_service "gitea.dev/services/actions"
	pull_service "gitea.dev/services/pull"
)

// Check words of a queued request.
const (
	CheckPending = "pending"
	CheckSuccess = "success"
	CheckFailure = "failure"
	CheckBlocked = "blocked"
)

// CheckState judges a queue commit: res is the merge gate's view of its statuses, runs its merge_queue runs.
// cause is set for blocked, failed names what failed.
func CheckState(res *pull_service.SlithubCommitStatusResult, runs *actions_service.MergeQueueRuns) (state, cause string, failed []string) {
	for _, s := range res.Statuses {
		st := s.State
		if !st.IsFailure() && !st.IsError() && !st.IsWarning() {
			continue
		}
		if len(res.Required) == 0 || slices.ContainsFunc(res.Required, func(p string) bool { return matches(p, s.Context) }) {
			failed = append(failed, s.Context)
		}
	}
	if len(failed) == 0 {
		failed = runs.NotPassed
	}

	if len(res.Required) > 0 {
		switch {
		case res.State.IsFailure():
			return CheckFailure, "", failed
		case res.State.IsSuccess():
			return CheckSuccess, "", nil
		}
		if cause = untriggerable(res, runs); cause != "" {
			return CheckBlocked, cause, nil
		}
		return CheckPending, "", nil
	}
	switch {
	case res.State.IsFailure() && len(res.Statuses) > 0, len(runs.NotPassed) > 0:
		return CheckFailure, "", failed
	case runs.Unfinished, len(res.Statuses) == 0:
		return CheckPending, "", nil
	case res.State.IsSuccess():
		return CheckSuccess, "", nil
	}
	return CheckPending, "", nil
}

// untriggerable names the required checks that neither a status nor a job of a merge_queue run can supply (RD-5).
func untriggerable(res *pull_service.SlithubCommitStatusResult, runs *actions_service.MergeQueueRuns) string {
	if runs.Open {
		return ""
	}
	var causes []string
	for _, p := range res.Required {
		supplied := slices.ContainsFunc(runs.Contexts, func(c string) bool { return matches(p, c) })
		for _, s := range res.Statuses {
			supplied = supplied || (matches(p, s.Context) && !s.IsFilteredWorkflow())
		}
		if !supplied {
			causes = append(causes, "The required check \""+p+"\" cannot be triggered by the merge_queue event: no workflow runs it on queue branches.")
		}
	}
	return strings.Join(causes, " ")
}

func matches(pattern, context string) bool {
	g, err := glob.Compile(pattern)
	if err != nil {
		log.Error("merge queue: glob %q: %v", pattern, err)
		return false
	}
	return g.Match(context)
}
