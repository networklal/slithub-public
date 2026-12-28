// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-021

import (
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	"gitea.dev/services/context"
)

// slithubPullRoles maps each listed change request to its author's role; authors without one have no entry.
// The posters must be loaded.
func slithubPullRoles(ctx *context.Context, issues issues_model.IssueList) (map[int64]issues_model.RoleInRepo, error) {
	roles := map[int64]issues_model.RoleInRepo{}
	perms := map[int64]access_model.Permission{}
	for _, issue := range issues {
		desc, err := roleDescriptor(ctx, ctx.Repo.Repository, issue.Poster, perms, issue, issue.HasOriginalAuthor())
		if err != nil {
			return nil, err
		}
		if desc.RoleInRepo != "" {
			roles[issue.ID] = desc.RoleInRepo
		}
	}
	return roles, nil
}
