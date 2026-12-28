// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
)

// RefuseLastOwnerApps refuses an account purge before anything changes when an organisation that u alone owns (the
// set upstream's purge deletes: u is an owner and the owner team has one member) owns an app in its subtree:
// 409 rule apps, the refusal of DeleteOrganization (X15-18, D-158, BR-IAM-06-013).
func RefuseLastOwnerApps(ctx context.Context, u *user_model.User) error {
	for page := 1; ; page++ {
		orgs, err := db.Find[organization.Organization](ctx, organization.FindOrgOptions{
			ListOptions:       db.ListOptions{PageSize: repo_model.RepositoryListDefaultPageSize, Page: page},
			UserID:            u.ID,
			IncludeVisibility: structs.VisibleTypePrivate,
		})
		if err != nil {
			return err
		}
		if len(orgs) == 0 {
			return nil
		}
		for _, org := range orgs {
			if err := refuseLastOwnerOrg(ctx, u, org); err != nil {
				return err
			}
		}
	}
}

func refuseLastOwnerOrg(ctx context.Context, u *user_model.User, org *organization.Organization) error {
	owner, err := organization.IsOrganizationOwner(ctx, org.ID, u.ID)
	if err != nil || !owner {
		return err
	}
	team, err := organization.GetOwnerTeam(ctx, org.ID)
	if err != nil || team.NumMembers != 1 {
		return err
	}
	// shortcut: the breadth-first walk duplicates groupdeletion.subtree, which this package cannot import (cycle).
	ids := []int64{org.ID}
	for i := 0; i < len(ids); i++ {
		for _, c := range grouptree.Children(ids[i]) {
			ids = append(ids, c.OrgID)
		}
	}
	names, err := slithub_apps_model.OwnedAppNames(ctx, ids)
	if err != nil || len(names) == 0 {
		return err
	}
	return util.NewAlreadyExistErrorf("group: rule apps: %s owns apps %s; delete them first", FullPath(org), strings.Join(names, ", "))
}
