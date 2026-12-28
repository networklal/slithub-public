// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package cipolicy holds the organisation CI policies (contract S28): the workflow policy of every repository of an
// organisation (BR-ORG-03-008), the default role for pipeline variables with its bulk migration (BR-ORG-03-027).
// It imports no services package that imports services/actions, so that services/actions can import it.
package cipolicy

import (
	"context"
	"path"
	"strings"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	policy_model "gitea.dev/models/slithub/policy"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"

	"go.yaml.in/yaml/v4"
)

// ActionPipelineVariablesMigrate is the summary event of MigratePipelineVariables (D4).
var ActionPipelineVariablesMigrate = audit_model.Define("pipeline_variables_migrate", "Disabled pipeline variables in repositories that do not use them.")

const (
	// MsgWorkflowsDisabled is the refusal of CheckEnabled (locale slithub.actions.workflows_disabled).
	MsgWorkflowsDisabled = "Workflows are disabled for all repositories of this organisation (rule actions.execution_policy)."
	// MsgAuditor is the refusal of the auditor class (D3, locale slithub.actions.policy_auditor).
	MsgAuditor = "Auditors have read-only access to this group."
	// triggerWorkflowDispatch is the trigger event upstream stores on a dispatched run (services/actions/workflow.go).
	triggerWorkflowDispatch = "workflow_dispatch"
)

// CheckEnabled refuses when actions.execution_policy resolves to disabled at the owner of repo.
func CheckEnabled(ctx context.Context, repo *repo_model.Repository) error {
	if registry.String(registry.KeyActionsExecutionPolicy, policy_model.OwnerScope(repo.OwnerID)) == registry.ExecutionPolicyDisabled {
		return util.ErrorWrapTranslatable(util.NewPermissionDeniedErrorf("%s", MsgWorkflowsDisabled), "slithub.actions.workflows_disabled")
	}
	return nil
}

// CheckRun refuses creating run from content when workflows are disabled, or when the policy is selected and a
// uses: reference of the workflow matches no line of actions.allowed_actions (an invalid-argument error, so
// upstream records the run as failed with the message).
func CheckRun(ctx context.Context, run *actions_model.ActionRun, content []byte) error {
	if err := run.LoadRepo(ctx); err != nil {
		return err
	}
	if err := CheckEnabled(ctx, run.Repo); err != nil {
		return err
	}
	scope := policy_model.OwnerScope(run.Repo.OwnerID)
	if registry.String(registry.KeyActionsExecutionPolicy, scope) != registry.ExecutionPolicySelected {
		return nil
	}
	return checkSelected(content, registry.AllowedActionLines(registry.String(registry.KeyActionsAllowedActions, scope)))
}

// CheckCalled checks the content of a reusable workflow that run calls, when the caller expands it: refused when
// workflows are disabled, or under selected when a uses: reference matches no line of the caller owner's allow list
// (X13-31, BR-ORG-03-008 #2). Composite actions inside a called action are resolved by the runner (SEC-26, D-110).
func CheckCalled(ctx context.Context, run *actions_model.ActionRun, content []byte) error {
	return CheckRun(ctx, run, content)
}

// StopIfDisabled cancels a task just picked up when workflows became disabled at the owner of its repository after
// the job was queued (X13-31, BR-ORG-03-008 #1), or when the policy is selected and the job's workflow payload uses an
// action the allow list in force at pick-up no longer admits, or cannot be checked (X15-16, fail closed); true when
// it did. The status is cancelled: the job was valid when queued.
func StopIfDisabled(ctx context.Context, t *actions_model.ActionTask) (bool, error) {
	if err := t.LoadJob(ctx); err != nil {
		return false, err
	}
	if err := t.Job.LoadRun(ctx); err != nil {
		return false, err
	}
	if err := t.Job.Run.LoadRepo(ctx); err != nil {
		return false, err
	}
	if CheckEnabled(ctx, t.Job.Run.Repo) == nil {
		scope := policy_model.OwnerScope(t.Job.Run.Repo.OwnerID)
		if registry.String(registry.KeyActionsExecutionPolicy, scope) != registry.ExecutionPolicySelected {
			return false, nil
		}
		if checkSelected(t.Job.WorkflowPayload, registry.AllowedActionLines(registry.String(registry.KeyActionsAllowedActions, scope))) == nil {
			return false, nil
		}
	}
	return true, actions_model.StopTask(ctx, t.ID, actions_model.StatusCancelled)
}

// checkSelected refuses a workflow whose uses: references cannot be decoded, or one of which matches no line of the
// allow list (contract S28 4.1 as amended by X12 section 2: fail closed under selected).
func checkSelected(content []byte, lines []string) error {
	refs, err := decodeUses(content)
	if err != nil {
		return util.NewInvalidArgumentErrorf("the workflow cannot be checked against the actions policy of the organisation (rule actions.allowed_actions)")
	}
	for _, ref := range refs {
		if !Allowed(ref, lines) {
			return util.NewInvalidArgumentErrorf("action %q is not allowed by the actions policy of the organisation (rule actions.allowed_actions)", ref)
		}
	}
	return nil
}

// CheckRerun re-checks the jobs of the latest attempt of run against the allow list when the policy of the owner of
// repo is selected (X12-12, BR-ORG-03-008 #2).
func CheckRerun(ctx context.Context, run *actions_model.ActionRun, repo *repo_model.Repository) error {
	scope := policy_model.OwnerScope(repo.OwnerID)
	if registry.String(registry.KeyActionsExecutionPolicy, scope) != registry.ExecutionPolicySelected {
		return nil
	}
	jobs, err := actions_model.GetLatestAttemptJobsByRun(ctx, run)
	if err != nil {
		return err
	}
	lines := registry.AllowedActionLines(registry.String(registry.KeyActionsAllowedActions, scope))
	for _, job := range jobs {
		if err := checkSelected(job.WorkflowPayload, lines); err != nil {
			return err
		}
	}
	return nil
}

// usesOf lists the step and job-level uses: references of a workflow; nil when it does not parse (upstream
// parsing reports that as before).
func usesOf(content []byte) []string {
	refs, _ := decodeUses(content)
	return refs
}

// decodeUses lists the step and job-level uses: references of a workflow, or the decode error.
func decodeUses(content []byte) ([]string, error) {
	var wf struct {
		Jobs map[string]struct {
			Uses  string `yaml:"uses"`
			Steps []struct {
				Uses string `yaml:"uses"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(content, &wf); err != nil {
		return nil, err
	}
	var refs []string
	for _, j := range wf.Jobs {
		if j.Uses != "" {
			refs = append(refs, j.Uses)
		}
		for _, s := range j.Steps {
			if s.Uses != "" {
				refs = append(refs, s.Uses)
			}
		}
	}
	return refs, nil
}

// Allowed reports whether ref passes the allow list: a local reference (./) always; otherwise a line matching the
// whole reference, or a line without @ matching the part before @ (path.Match patterns).
func Allowed(ref string, lines []string) bool {
	if strings.HasPrefix(ref, "./") {
		return true
	}
	name, _, _ := strings.Cut(ref, "@")
	for _, l := range lines {
		target := ref
		if !strings.Contains(l, "@") {
			target = name
		}
		if ok, _ := path.Match(l, target); ok {
			return true
		}
	}
	return false
}

// authorizeOwner refuses a doer who is neither site administrator nor owner of org, and the auditor class (D3).
func authorizeOwner(ctx context.Context, doer, org *user_model.User) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	if !doer.IsAdmin {
		ok, err := organization.IsOrganizationOwner(ctx, org.ID, doer.ID)
		if err != nil {
			return err
		}
		if !ok {
			return util.ErrPermissionDenied
		}
	}
	class, _, err := slithub_userclass_model.Class(ctx, doer)
	if err != nil {
		return err
	}
	if class == slithub_userclass_model.ClassAuditor {
		return util.ErrorWrapTranslatable(util.NewPermissionDeniedErrorf("%s", MsgAuditor), "slithub.actions.policy_auditor")
	}
	return nil
}

// SaveOrgPolicy stores the workflow policy, the allow list and the pipeline variables role of org for doer; only
// the keys whose value changed are written (setting_set events with before and after, F3 checks and locks).
func SaveOrgPolicy(ctx context.Context, doer, org *user_model.User, policy, allowed, role string) error {
	if err := authorizeOwner(ctx, doer, org); err != nil {
		return err
	}
	scope := slithub_setting.ScopeOfOrg(org)
	values := map[string]any{}
	for key, v := range map[string]string{
		registry.KeyActionsExecutionPolicy:       policy,
		registry.KeyActionsAllowedActions:        strings.Join(registry.AllowedActionLines(allowed), "\n"),
		registry.KeyActionsPipelineVariablesRole: role,
	} {
		if registry.Resolve(key, scope).Value != v {
			values[key] = v
		}
	}
	return slithub_setting.SetManyAs(ctx, doer, scope, values, nil)
}

// usesPipelineVariables reports whether repo has a repository Actions variable or a workflow_dispatch run (Q4).
func usesPipelineVariables(ctx context.Context, repoID int64) (bool, error) {
	n, err := db.Count[actions_model.ActionVariable](ctx, actions_model.FindVariablesOpts{RepoID: repoID})
	if err != nil || n > 0 {
		return n > 0, err
	}
	n, err = db.Count[actions_model.ActionRun](ctx, actions_model.FindRunOptions{RepoID: repoID, TriggerEvent: triggerWorkflowDispatch})
	return n > 0, err
}

// groupRepos lists the repositories of org and of every subgroup below it.
func groupRepos(ctx context.Context, orgID int64) ([]*repo_model.Repository, error) {
	repos, err := repo_model.GetOrgRepositories(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, c := range grouptree.Children(orgID) {
		sub, err := groupRepos(ctx, c.OrgID)
		if err != nil {
			return nil, err
		}
		repos = append(repos, sub...)
	}
	return repos, nil
}

// MigratePipelineVariables sets actions.pipeline_variables_role to nobody on every repository of org and its
// subgroups that does not use pipeline variables and has no nobody row yet, in one transaction with one
// setting_set event per changed repository and one pipeline_variables_migrate summary (D4). It returns the count.
func MigratePipelineVariables(ctx context.Context, doer, org *user_model.User) (int, error) {
	if err := authorizeOwner(ctx, doer, org); err != nil {
		return 0, err
	}
	changed := []int64{}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		repos, err := groupRepos(ctx, org.ID)
		if err != nil {
			return err
		}
		for _, repo := range repos {
			scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
			if err != nil {
				return err
			}
			if cur := registry.Resolve(registry.KeyActionsPipelineVariablesRole, scope).Current; cur != nil && cur.Value == registry.PipelineVariablesNobody {
				continue
			}
			used, err := usesPipelineVariables(ctx, repo.ID)
			if err != nil {
				return err
			}
			if used {
				continue
			}
			if err := slithub_setting.SetManyAs(ctx, doer, scope, map[string]any{registry.KeyActionsPipelineVariablesRole: registry.PipelineVariablesNobody}, nil); err != nil {
				return err
			}
			changed = append(changed, repo.ID)
		}
		return slithub_audit.RecordTx(ctx, doer, ActionPipelineVariablesMigrate,
			audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: org.ID, Name: org.Name},
			map[string]any{"candidates": len(repos)}, map[string]any{"repo_ids": changed})
	})
	if err != nil {
		if lerr := slithub_setting_model.Load(ctx); lerr != nil { // the cache may hold rows of the rolled-back writes
			return 0, lerr
		}
		return 0, err
	}
	return len(changed), nil
}

// RepoState reports whether workflows are disabled at the owner of repo and pipeline variables at repo.
func RepoState(ctx context.Context, repo *repo_model.Repository) (workflowsDisabled, variablesDisabled bool, err error) {
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return false, false, err
	}
	return CheckEnabled(ctx, repo) != nil,
		registry.String(registry.KeyActionsPipelineVariablesRole, scope) == registry.PipelineVariablesNobody, nil
}

// CopyDefaults copies the pipeline variables role of the organisation (or an ancestor group) into a new
// repository row, so a later change of the group default does not touch it (BR-ORG-03-027).
func CopyDefaults(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	if !repo.Owner.IsOrganization() {
		return nil
	}
	eff := registry.Resolve(registry.KeyActionsPipelineVariablesRole, policy_model.OwnerScope(repo.OwnerID))
	if eff.Source != registry.ScopeOrg {
		return nil
	}
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return err
	}
	return slithub_setting.SetMany(ctx, doer, scope, map[string]any{registry.KeyActionsPipelineVariablesRole: eff.Value})
}
