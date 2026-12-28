// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// CheckBuiltinTemplates refuses (T5) a new repository of owner that asks for a .gitignore, licence or label template
// while repos.builtin_templates is off; a personal namespace resolves at instance scope (BR-REPO-01-009 Rule 5).
func CheckBuiltinTemplates(ctx context.Context, owner *user_model.User, gitignores, license, issueLabels string) error {
	if gitignores == "" && license == "" && issueLabels == "" {
		return nil
	}
	s := slithub_setting.ScopeInstance()
	if owner.IsOrganization() {
		s = slithub_setting.ScopeOfOrg(owner)
	}
	if registry.Bool(registry.KeyReposBuiltinTemplates, s) {
		return nil
	}
	return util.ErrorWrap(util.ErrUnprocessableContent, "templates: rule repos.builtin_templates: built-in templates are turned off for %s", owner.Name)
}
