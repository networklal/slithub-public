// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/models/db"
	environment_model "gitea.dev/models/slithub/environment"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
)

// read-only environments page (contract W18-PLANS01 4.4, BR-PLANS-01-011)

const tplEnvironments templates.TplName = "slithub/repo/environments"

type environmentRow struct {
	Name, Policy               string
	RequireReviewers           bool
	Reviewers, Branches, Names []string
}

// RepoEnvironments shows each environment with its reviewers, branch rule and secret names; it never decrypts.
func RepoEnvironments(ctx *context.Context) {
	envs, _, err := environment_model.List(ctx, ctx.Repo.Repository.ID, db.ListOptions{})
	if err != nil {
		ctx.ServerError("List", err)
		return
	}
	list := make([]*environmentRow, 0, len(envs))
	reviewerIDs := make([][]int64, len(envs))
	var all []int64
	for i, env := range envs {
		if reviewerIDs[i], err = environment_model.ReviewerIDs(ctx, env.ID); err != nil {
			ctx.ServerError("ReviewerIDs", err)
			return
		}
		all = append(all, reviewerIDs[i]...)
	}
	users, err := user_model.GetUsersMapByIDs(ctx, all)
	if err != nil {
		ctx.ServerError("GetUsersMapByIDs", err)
		return
	}
	for i, env := range envs {
		row := &environmentRow{Name: env.Name, Policy: env.BranchPolicy, RequireReviewers: env.RequireReviewers}
		for _, id := range reviewerIDs[i] {
			u := users[id]
			if u == nil {
				u = user_model.NewGhostUser()
			}
			row.Reviewers = append(row.Reviewers, u.Name)
		}
		branches, err := environment_model.Branches(ctx, env.ID)
		if err != nil {
			ctx.ServerError("Branches", err)
			return
		}
		for _, b := range branches {
			row.Branches = append(row.Branches, b.Name)
		}
		secrets, err := environment_model.Secrets(ctx, env.ID)
		if err != nil {
			ctx.ServerError("Secrets", err)
			return
		}
		for _, s := range secrets {
			row.Names = append(row.Names, s.Name)
		}
		list = append(list, row)
	}
	ctx.Data["Title"] = ctx.Tr("slithub.environment.title")
	ctx.Data["PageIsSettingsSlithubEnvironments"] = true
	ctx.Data["SlithubEnvironments"] = list
	ctx.HTML(http.StatusOK, tplEnvironments)
}
