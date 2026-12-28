// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_cipolicy "gitea.dev/services/slithub/cipolicy"
)

// OrgCIPolicyData fills the workflow policy section of the organisation Actions general page (BR-ORG-03-008, -027).
func OrgCIPolicyData(ctx *context.Context, orgID int64) {
	scope := policy_model.OwnerScope(orgID)
	ctx.Data["SlithubCIPolicy"] = registry.String(registry.KeyActionsExecutionPolicy, scope)
	ctx.Data["SlithubAllowedActions"] = registry.String(registry.KeyActionsAllowedActions, scope)
	ctx.Data["SlithubVariablesRole"] = registry.String(registry.KeyActionsPipelineVariablesRole, scope)
	locked := false
	for _, key := range []string{registry.KeyActionsExecutionPolicy, registry.KeyActionsAllowedActions, registry.KeyActionsPipelineVariablesRole} {
		locked = locked || registry.Resolve(key, scope).LockedAt == registry.ScopeInstance
	}
	ctx.Data["SlithubCIPolicyLocked"] = locked
	ctx.Data["SlithubCIPolicies"] = []string{registry.ExecutionPolicyAll, registry.ExecutionPolicyDisabled, registry.ExecutionPolicySelected}
	ctx.Data["SlithubVariablesRoles"] = []string{registry.PipelineVariablesWrite, registry.PipelineVariablesAdmin, registry.PipelineVariablesOwner, registry.PipelineVariablesNobody}
}

// HandleOrgCIPolicy handles the posts of the workflow policy forms; false when the post is an upstream form.
func HandleOrgCIPolicy(ctx *context.Context, _ int64) bool {
	var err error
	switch ctx.FormString("slithub_ci_policy") {
	case "save":
		err = slithub_cipolicy.SaveOrgPolicy(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.FormString("slithub_execution_policy"),
			ctx.FormString("slithub_allowed_actions"), ctx.FormString("slithub_variables_role"))
		if err == nil {
			ctx.Flash.Success(ctx.Tr("settings.saved_successfully"))
		}
	case "migrate":
		var n int
		n, err = slithub_cipolicy.MigratePipelineVariables(ctx, ctx.Doer, ctx.Org.Organization.AsUser())
		if err == nil {
			ctx.Flash.Success(ctx.Tr("slithub.actions.variables_migrated", n))
		}
	default:
		return false
	}
	switch {
	case err == nil:
	case errors.Is(err, util.ErrUnprocessableContent), errors.Is(err, util.ErrPermissionDenied), errors.Is(err, util.ErrAlreadyExist),
		errors.Is(err, util.ErrInvalidArgument), errors.Is(err, util.ErrNotExist):
		ctx.Flash.Error(err.Error()) // the rule message (validation, lock, auditor), never another error text (A-22)
	default:
		ctx.ServerError("slithub ci policy", err)
		return true
	}
	ctx.Redirect(ctx.Org.OrgLink + "/settings/actions/general")
	return true
}

// RepoCIPolicyData fills the disabled notices of the repository Actions general page (BR-ORG-03-008, -027).
func RepoCIPolicyData(ctx *context.Context) {
	workflows, variables, err := slithub_cipolicy.RepoState(ctx, ctx.Repo.Repository)
	if err != nil { // a one-line hook cannot stop the upstream page: log and show no notice
		log.Error("slithub ci policy state of %s: %v", ctx.Repo.Repository.FullName(), err)
	}
	ctx.Data["SlithubWorkflowsDisabled"] = workflows
	ctx.Data["SlithubVariablesDisabled"] = variables
}
