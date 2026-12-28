// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package actionvar keeps CI/CD variable protection (BR-ADMIN-03-024, contract S2 D10). It imports no services
// package that imports services/actions, so that services/actions can import it.
package actionvar

import (
	"context"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionVariableProtect records the protection of a new CI/CD variable (X4-40, A-52 a).
var ActionVariableProtect = audit_model.Define("variable_protect", "Protected a new CI/CD variable.")

// ownerScope is where actions.protect_new_variables resolves for v: the repository's owner, the variable's owner,
// or the instance for a global variable.
func ownerScope(ctx context.Context, v *actions_model.ActionVariable) (registry.Scope, error) {
	switch {
	case v.RepoID > 0:
		repo, err := repo_model.GetRepositoryByID(ctx, v.RepoID)
		if err != nil {
			return registry.Scope{}, err
		}
		return policy_model.OwnerScope(repo.OwnerID), nil
	case v.OwnerID > 0:
		return policy_model.OwnerScope(v.OwnerID), nil
	}
	return registry.Scope{Kind: registry.ScopeInstance}, nil
}

// ProtectNewVariable writes the protection row of a new variable when actions.protect_new_variables resolves true.
func ProtectNewVariable(ctx context.Context, v *actions_model.ActionVariable) error {
	s, err := ownerScope(ctx, v)
	if err != nil {
		return err
	}
	if !registry.Bool(registry.KeyActionsProtectNewVariables, s) {
		return nil
	}
	return db.WithTx(ctx, func(ctx context.Context) error { // joins the caller's transaction (X4-40, A-52 a)
		if err := policy_model.ProtectVariable(ctx, v.ID); err != nil {
			return err
		}
		ref := audit.ScopeSystem()
		switch {
		case v.RepoID > 0:
			repo, err := repo_model.GetRepositoryByID(ctx, v.RepoID)
			if err != nil {
				return err
			}
			ref = audit.ScopeFromRepository(repo)
		case v.OwnerID > 0:
			ref = audit.ScopeFromUserID(ctx, v.OwnerID)
		}
		return slithub_audit.RecordTx(ctx, adminflag.Doer(ctx), ActionVariableProtect, ref, nil,
			map[string]any{"variable_id": v.ID, "name": v.Name, "rule": registry.KeyActionsProtectNewVariables})
	})
}

// VariableProtected reports whether the variable is protected; a read error counts as not protected and is logged.
func VariableProtected(ctx context.Context, variableID int64) bool {
	ok, err := policy_model.IsVariableProtected(ctx, variableID)
	if err != nil {
		log.Error("slithub variable protection %d: %v", variableID, err)
	}
	return ok
}

// VariablesOfRun is actions_model.GetVariablesOfRun without the protected variables when the run's ref is not a
// protected branch, with the variables of the F5 ancestor groups of the owner (BR-ORG-03-033). Precedence
// Repo > Org / User > nearer ancestor > farther ancestor > Global; a hidden name does not fall back to a lower level.
func VariablesOfRun(ctx context.Context, run *actions_model.ActionRun) (map[string]string, error) {
	if err := run.LoadRepo(ctx); err != nil {
		return nil, err
	}
	levels := []actions_model.FindVariablesOpts{{}}
	ancestors := grouptree.Ancestors(run.Repo.OwnerID) // parent first, root last
	for i := len(ancestors) - 1; i >= 0; i-- {
		levels = append(levels, actions_model.FindVariablesOpts{OwnerID: ancestors[i]})
	}
	levels = append(levels, actions_model.FindVariablesOpts{OwnerID: run.Repo.OwnerID}, actions_model.FindVariablesOpts{RepoID: run.RepoID})
	var all []*actions_model.ActionVariable
	for _, opts := range levels {
		vs, err := db.Find[actions_model.ActionVariable](ctx, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, vs...)
	}
	hide := map[int64]bool{}
	protectedRef, err := ProtectedAllowed(ctx, run)
	if err != nil {
		return nil, err
	}
	if !protectedRef {
		ids := make([]int64, 0, len(all))
		for _, v := range all {
			ids = append(ids, v.ID)
		}
		var err error
		if hide, err = policy_model.ProtectedVariableIDs(ctx, ids); err != nil {
			return nil, err
		}
	}
	variables := map[string]string{}
	for _, v := range all {
		if hide[v.ID] {
			// a hidden variable also hides the same name from the levels it overrides (x3 review fix, S2 D10)
			delete(variables, v.Name)
		} else {
			variables[v.Name] = v.Data
		}
	}
	if err := addDeployUser(ctx, run, all, variables); err != nil {
		return nil, err
	}
	return variables, nil
}

// deployUserVar is the pipeline variable that carries the username of the reserved deploy token (BR-IAM-05-020).
const deployUserVar = "CI_DEPLOY_USER"

// addDeployUser sets CI_DEPLOY_USER from the reserved deploy token of the run repository or its groups, unless a
// variable of that name exists at any level, a hidden protected one included (contract S43 section 2).
func addDeployUser(ctx context.Context, run *actions_model.ActionRun, all []*actions_model.ActionVariable, variables map[string]string) error {
	for _, v := range all {
		if v.Name == deployUserVar {
			return nil
		}
	}
	user, _, ok, err := deploytoken_model.Reserved(ctx, run.Repo)
	if ok {
		variables[deployUserVar] = user
	}
	return err
}
