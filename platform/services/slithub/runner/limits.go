// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gitea.dev/actionslib/pkg/model"
	actions_model "gitea.dev/models/actions"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Unit constants (A-50), not limits.
const (
	kib = 1024
	mib = 1024 * 1024
	day = 24 * time.Hour
)

// MsgDispatchInputsRefused is the refusal of CheckDispatchInputs (locale slithub.actions.dispatch_inputs_refused).
const MsgDispatchInputsRefused = "Starting this workflow with inputs is not allowed for your role (rule actions.pipeline_variables_role)."

func instance() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

// JobTimeout is actions.job_timeout_minutes: the job stop limit and the job token lifetime (C6 D5).
func JobTimeout() time.Duration {
	return time.Duration(registry.Int(registry.KeyActionsJobTimeoutMinutes, instance())) * time.Minute
}

// JobTimeoutCutoff is now minus JobTimeout.
func JobTimeoutCutoff() timeutil.TimeStamp {
	return timeutil.TimeStamp(time.Now().Add(-JobTimeout()).Unix())
}

// MarkJobTimeouts writes the actions.job_timeout_minutes reason for every running task started before cutoff.
func MarkJobTimeouts(ctx context.Context, cutoff timeutil.TimeStamp) error {
	return slithub_runner_model.MarkStopped(ctx, cutoff, registry.KeyActionsJobTimeoutMinutes)
}

// StopLongRuns marks every running task of a run started more than actions.run_timeout_days ago and stops it
// through stopTasks, upstream's stop path passed by the hook (BR-PLANS-06-010).
func StopLongRuns(ctx context.Context, stopTasks func(context.Context, actions_model.FindTaskOptions) error) error {
	days := registry.Int(registry.KeyActionsRunTimeoutDays, instance())
	cutoff := timeutil.TimeStamp(time.Now().Add(-time.Duration(days) * day).Unix())
	tasks, err := slithub_runner_model.MarkRunStops(ctx, cutoff, registry.KeyActionsRunTimeoutDays)
	if err != nil {
		return err
	}
	for _, t := range tasks {
		if err := stopTasks(ctx, actions_model.FindTaskOptions{JobID: t.JobID, Status: actions_model.StatusRunning}); err != nil {
			return err
		}
	}
	return nil
}

// MaxJobsPerRun is actions.max_jobs_per_run (at most upstream's MaxJobNumPerRun, S10 Q4).
func MaxJobsPerRun() int64 {
	return registry.Int(registry.KeyActionsMaxJobsPerRun, instance())
}

// MarkMatrixLimit records the actions.max_jobs_per_run reason when err is upstream's matrix-limit error
// (modules/actions/jobparser: "exceeding the limit of <n>"). shortcut: matches upstream's text; a typed error in
// jobparser if that text changes.
func MarkMatrixLimit(ctx context.Context, job *actions_model.ActionRunJob, err error, maxCombinations int) {
	if err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("exceeding the limit of %d", maxCombinations)) {
		return
	}
	log.Warn("job %d: matrix expansion exceeds the maximum of %d jobs (rule actions.max_jobs_per_run)", job.ID, MaxJobsPerRun())
	if mErr := slithub_runner_model.MarkJobs(ctx, []*actions_model.ActionRunJob{{ID: job.ID}}, registry.KeyActionsMaxJobsPerRun); mErr != nil {
		log.Warn("mark matrix limit of job %d: %v", job.ID, mErr)
	}
}

// CheckWorkflowSize refuses a workflow file over actions.max_workflow_kb (BR-PLANS-06-010 #2).
func CheckWorkflowSize(content []byte) error {
	maxKB := registry.Int(registry.KeyActionsMaxWorkflowKB, instance())
	if int64(len(content)) <= maxKB*kib {
		return nil
	}
	msg := fmt.Sprintf("workflow file is %d KiB, over the maximum of %d KiB (rule actions.max_workflow_kb)", (int64(len(content))+kib-1)/kib, maxKB)
	return util.ErrorWrapTranslatable(util.NewInvalidArgumentErrorf("%s", msg), "actions.runs.invalid_workflow_helper", msg)
}

// CheckArtifactSize refuses an artifact over actions.max_artifact_mb (BR-PLANS-06-015).
func CheckArtifactSize(size int64) error {
	maxMB := registry.Int(registry.KeyActionsMaxArtifactMB, instance())
	if size <= maxMB*mib {
		return nil
	}
	return util.NewInvalidArgumentErrorf("artifact is %d MiB, over the maximum of %d MiB (rule actions.max_artifact_mb)", (size+mib-1)/mib, maxMB)
}

// ErrArtifactLength refuses an artifact upload whose length is not declared (BR-PLANS-06-015, X8-20).
var ErrArtifactLength = util.NewInvalidArgumentErrorf("artifact upload needs a declared length (rule actions.max_artifact_mb)")

// CheckArtifactLength refuses an undeclared length (size below 0), else checks size against actions.max_artifact_mb.
func CheckArtifactLength(size int64) error {
	if size < 0 {
		return ErrArtifactLength
	}
	return CheckArtifactSize(size)
}

// CheckArtifactChunk refuses a chunk range outside 0 <= start <= end < total, else checks total against
// actions.max_artifact_mb; end below total bounds every chunk end by the checked total (X8-20).
func CheckArtifactChunk(start, end, total int64) error {
	if start < 0 || start > end || end >= total {
		return util.NewInvalidArgumentErrorf("artifact chunk range is invalid (rule actions.max_artifact_mb)")
	}
	return CheckArtifactSize(total)
}

// PrepareEndlessStop runs the slithub stops before upstream's timeout stop: StopLongRuns and MarkJobTimeouts errors
// are logged, never returned, so the upstream stop always runs (X8-17). It returns the job timeout cutoff.
func PrepareEndlessStop(ctx context.Context, stopTasks func(context.Context, actions_model.FindTaskOptions) error) timeutil.TimeStamp {
	if err := StopLongRuns(ctx, stopTasks); err != nil {
		log.Error("slithub stop long runs: %v", err)
	}
	cutoff := JobTimeoutCutoff()
	if err := MarkJobTimeouts(ctx, cutoff); err != nil {
		log.Error("slithub mark job timeouts: %v", err)
	}
	return cutoff
}

// LogRetentionDays is actions.log_retention_days; 0 keeps job logs with their run (C6 D7).
func LogRetentionDays() int64 {
	return registry.Int(registry.KeyActionsLogRetentionDays, instance())
}

// CheckDispatchSupplied applies CheckDispatchInputs only when the caller supplied a value: an input whose value
// differs from its declared default (inputs after the caller's values and the defaults are filled in). A dispatch
// that sends no inputs, or only the defaults, starts for every user who may dispatch (BR-ORG-03-027 #4).
func CheckDispatchSupplied(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, wd *model.WorkflowDispatch, inputs map[string]any) error {
	if wd == nil {
		return nil
	}
	for name, in := range wd.Inputs {
		v, ok := inputs[name]
		if !ok {
			continue
		}
		def := in.Default
		if in.Type == "boolean" && def == "" {
			def = "false"
		}
		if fmt.Sprint(v) != def {
			return CheckDispatchInputs(ctx, doer, repo, wd)
		}
	}
	return nil
}

// CheckDispatchInputs refuses starting a workflow that declares inputs when actions.pipeline_variables_role at the
// repository scope is nobody, admin and the doer is not a repository administrator, or owner and the doer is not
// an owner of the repository (BR-ADMIN-03-024, BR-ORG-03-027).
func CheckDispatchInputs(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, wd *model.WorkflowDispatch) error {
	if wd == nil || len(wd.Inputs) == 0 {
		return nil
	}
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return err
	}
	switch role := registry.String(registry.KeyActionsPipelineVariablesRole, scope); role {
	case registry.PipelineVariablesNobody:
	case registry.PipelineVariablesAdmin, registry.PipelineVariablesOwner:
		perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer) // slithub: BR-GOV-02-008
		if err != nil {
			return err
		}
		if (role == registry.PipelineVariablesAdmin && perm.IsAdmin()) || perm.IsOwner() {
			return nil
		}
	default:
		return nil
	}
	return util.ErrorWrapTranslatable(util.NewPermissionDeniedErrorf("%s", MsgDispatchInputsRefused), "slithub.actions.dispatch_inputs_refused")
}
