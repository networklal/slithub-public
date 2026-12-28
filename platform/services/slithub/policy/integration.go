// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	policy_model "gitea.dev/models/slithub/policy"
	user_model "gitea.dev/models/user"
	"gitea.dev/models/webhook"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	gitea_context "gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// CheckWebhookType refuses making an integration of a type outside webhook.allowed_types active (BR-ADMIN-03-042 #2).
func CheckWebhookType(hookType string, active bool) error {
	if active && !policy_model.WebhookTypeAllowed(hookType) {
		return util.ErrorWrap(util.ErrPermissionDenied, "type: rule %s: integration %s is not allowed on this instance", registry.KeyWebhookAllowedTypes, hookType)
	}
	return nil
}

// RefuseWebhookType is CheckWebhookType for the web forms: it flashes the refusal and redirects; true when it did.
func RefuseWebhookType(ctx *gitea_context.Context, hookType string, active bool, redirect string) bool {
	if CheckWebhookType(hookType, active) == nil {
		return false
	}
	ctx.Flash.Error(ctx.Tr("slithub.webhooks.type_not_allowed", hookType))
	ctx.Redirect(redirect)
	return true
}

// ListCustomIntegrations lists, newest first, the repositories whose webhooks differ from the default webhooks,
// optionally of one type; site administrators only (BR-ADMIN-03-042 #5, #6).
func ListCustomIntegrations(ctx context.Context, doer *user_model.User, hookType string, opts db.ListOptions) ([]*structs.SlithubCustomIntegration, int64, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, 0, err
	}
	if hookType != "" && !slices.Contains(registry.WebhookTypes, hookType) {
		return nil, 0, unprocessable("type: rule hook_type: %q is not an integration type", hookType)
	}
	ids, total, err := policy_model.CustomIntegrationRepos(ctx, hookType, opts)
	if err != nil {
		return nil, 0, err
	}
	repos, err := repo_model.GetRepositoriesMapByIDs(ctx, ids)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*structs.SlithubCustomIntegration, 0, len(ids))
	for _, id := range ids {
		r, ok := repos[id]
		if !ok {
			continue
		}
		hooks, err := db.Find[webhook.Webhook](ctx, webhook.ListWebhookOptions{RepoID: id})
		if err != nil {
			return nil, 0, err
		}
		types := []string{}
		for _, h := range hooks {
			if !slices.Contains(types, h.Type) {
				types = append(types, h.Type)
			}
		}
		slices.Sort(types)
		res = append(res, &structs.SlithubCustomIntegration{RepoID: id, FullName: r.FullName(), Types: types})
	}
	return res, total, nil
}

// SetAllowedTypes stores webhook.allowed_types at instance scope through F3 (validation, permission, setting_set).
func SetAllowedTypes(ctx context.Context, doer *user_model.User, value string) error {
	_, err := slithub_setting.Set(ctx, doer, slithub_setting.ScopeInstance(), registry.KeyWebhookAllowedTypes, value)
	return err
}

// AllowedTypes is the current value of webhook.allowed_types.
func AllowedTypes() string {
	return registry.String(registry.KeyWebhookAllowedTypes, instance())
}
