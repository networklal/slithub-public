// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// Runner and job limit keys (contract S10 section 3, decision contract C6).
const (
	KeyActionsRunnerRegistrationEnabled = "actions.runner_registration_enabled"
	KeyActionsAllowPersistentRunners    = "actions.allow_persistent_runners"
	KeyActionsSecretsUnprotectedRefs    = "actions.secrets_unprotected_refs"
	KeyActionsMaxRunningTasks           = "actions.max_running_tasks"
	KeyActionsJobTimeoutMinutes         = "actions.job_timeout_minutes"
	KeyActionsRunTimeoutDays            = "actions.run_timeout_days"
	KeyActionsMaxLogSizeMB              = "actions.max_log_size_mb"
	KeyActionsLogRetentionDays          = "actions.log_retention_days"
	KeyActionsMaxJobsPerRun             = "actions.max_jobs_per_run"
	KeyActionsMaxWorkflowKB             = "actions.max_workflow_kb"
	KeyActionsMaxArtifactMB             = "actions.max_artifact_mb"
	KeyActionsPipelineVariablesRole     = "actions.pipeline_variables_role"
	KeyActionsExecutionPolicy           = "actions.execution_policy"
	KeyActionsAllowedActions            = "actions.allowed_actions"
	KeyActionsRunnerAuthTokens          = "actions.runner_auth_tokens" // contract S39, BR-IAM-05-016
)

// Values of actions.execution_policy (BR-ORG-03-008).
const (
	ExecutionPolicyAll      = "all"
	ExecutionPolicyDisabled = "disabled"
	ExecutionPolicySelected = "selected"
)

// Values of actions.pipeline_variables_role.
const (
	PipelineVariablesWrite  = "write"
	PipelineVariablesAdmin  = "admin"
	PipelineVariablesOwner  = "owner"
	PipelineVariablesNobody = "nobody"
)

// maxJobsPerRunCeiling mirrors upstream actions_model.MaxJobNumPerRun (the web view indexes jobs below it, S10 Q4).
const maxJobsPerRunCeiling = 256

// checkPipelineVariablesRole accepts write, admin, owner or nobody (rule pipeline_variables_role).
func checkPipelineVariablesRole(v any) error {
	if !slices.Contains([]string{PipelineVariablesWrite, PipelineVariablesAdmin, PipelineVariablesOwner, PipelineVariablesNobody}, v.(string)) {
		return fmt.Errorf("rule pipeline_variables_role: must be write, admin, owner or nobody")
	}
	return nil
}

// AllowedActionLines splits an actions.allowed_actions value into its non-empty trimmed lines.
func AllowedActionLines(v string) []string {
	var lines []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

const (
	maxAllowedActionLines = 200  // robustness bound of the setting value, A-50
	maxAllowedActionBytes = 8192 // robustness bound of the setting value, A-50
)

// checkAllowedActions accepts one path.Match pattern per line without whitespace (rule allowed_actions), at most
// maxAllowedActionLines patterns and maxAllowedActionBytes bytes (rule allowed_actions_size, X12-13).
func checkAllowedActions(v any) error {
	lines := AllowedActionLines(v.(string))
	if len(v.(string)) > maxAllowedActionBytes || len(lines) > maxAllowedActionLines {
		return fmt.Errorf("rule allowed_actions_size: at most %d patterns and %d bytes", maxAllowedActionLines, maxAllowedActionBytes)
	}
	for _, l := range lines {
		if _, err := path.Match(l, ""); strings.ContainsAny(l, " \t") || err != nil {
			return fmt.Errorf("rule allowed_actions: %s is not a valid pattern", l)
		}
	}
	return nil
}

func adminLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	e := instanceLimit(key, unit, desc, def, minV, maxV)
	e.AdminOnly = true
	return e
}

func init() {
	instOrg := []ScopeKind{ScopeInstance, ScopeOrg}
	register(
		switchEntry(KeyActionsRunnerRegistrationEnabled, "Runners may register and registration tokens may be issued.", instOrg, true, true),
		switchEntry(KeyActionsAllowPersistentRunners, "Non-ephemeral runners may register.", []ScopeKind{ScopeInstance}, false, true),
		switchEntry(KeyActionsRunnerAuthTokens, "Runners register only with a runner authentication token; shared registration tokens are refused.", []ScopeKind{ScopeInstance}, false, true),
		switchEntry(KeyActionsSecretsUnprotectedRefs, "Secrets reach runs of unprotected refs (fork pull requests never).", allScopes, true, false),
		adminLimit(KeyActionsMaxRunningTasks, "tasks", "Jobs running at once on the instance; above it runners get no task.", 2, 1, 64),
		adminLimit(KeyActionsJobTimeoutMinutes, "minutes", "A job running longer is cancelled; also the job token lifetime.", 360, 1, 7200),
		adminLimit(KeyActionsRunTimeoutDays, "days", "Jobs of a run started longer ago are cancelled.", 35, 1, 3650),
		adminLimit(KeyActionsMaxLogSizeMB, "MiB", "Job log size per task; past it one marker row is stored and later rows are not (A-80).", 50, 1, 1024),
		adminLimit(KeyActionsLogRetentionDays, "days", "Job logs older than this are removed; 0 keeps them with the run.", 0, 0, 3650),
		adminLimit(KeyActionsMaxJobsPerRun, "jobs", "Jobs a workflow run may hold, matrix and reusable expansion included.", maxJobsPerRunCeiling, 1, maxJobsPerRunCeiling),
		adminLimit(KeyActionsMaxWorkflowKB, "KiB", "Largest workflow file a run is created from.", 500, 1, 10240),
		adminLimit(KeyActionsMaxArtifactMB, "MiB", "Largest build artifact accepted.", 1024, 1, 10240),
		&Entry{
			Key: KeyActionsPipelineVariablesRole, Unit: "role", Kind: KindValue, Type: TypeString,
			Description: "Who may start a workflow that declares inputs: write, admin, owner or nobody; new repositories of an organisation copy the group value (BR-ORG-03-027).",
			Default:     func() any { return PipelineVariablesWrite }, Scopes: allScopes, Lockable: true,
			Check: checkPipelineVariablesRole,
		},
		&Entry{
			Key: KeyActionsExecutionPolicy, Unit: "policy", Kind: KindValue, Type: TypeString,
			Description: "Workflows of the repositories of an organisation: all allowed, disabled, or only selected actions (BR-ORG-03-008).",
			Default:     func() any { return ExecutionPolicyAll },
			Enum:        []string{ExecutionPolicyAll, ExecutionPolicyDisabled, ExecutionPolicySelected},
			Scopes:      instOrg, Lockable: true,
		},
		&Entry{
			Key: KeyActionsAllowedActions, Unit: "patterns", Kind: KindValue, Type: TypeString,
			Description: "Actions allowed when actions.execution_policy is selected, one pattern per line such as actions/checkout@* (BR-ORG-03-008).",
			Default:     func() any { return "" }, Scopes: instOrg, Lockable: true,
			Check: checkAllowedActions,
		},
	)
}
