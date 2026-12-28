// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

const tplRepoApprovalRules templates.TplName = "slithub/repo/approval_rules"

// RepoApprovalRules shows the approval rules of a repository; ?id= fills the form with one of them (contract
// W18-CR04b D14, BR-CR-04-008).
func RepoApprovalRules(ctx *context.Context) {
	rules, err := slithub_mergerule.List(ctx, ctx.Doer, ctx.Repo.Repository)
	if err != nil {
		ctx.ServerError("ListApprovalRules", err)
		return
	}
	views, form := make([]*api.SlithubApprovalRule, 0, len(rules)), &api.SlithubApprovalRule{}
	for _, rule := range rules {
		v, err := slithub_mergerule.View(ctx, ctx.Repo.Repository, rule)
		if err != nil {
			ctx.ServerError("View", err)
			return
		}
		views = append(views, v)
		if v.ID == ctx.FormInt64("id") {
			form = v
		}
	}
	ctx.Data["Title"] = ctx.Tr("slithub.approval_rule.page_title")
	ctx.Data["PageIsSettingsBranches"] = true
	ctx.Data["SlithubApprovalRules"] = views
	ctx.Data["SlithubApprovalRule"] = form
	ctx.HTML(http.StatusOK, tplRepoApprovalRules)
}

func commaList(s string) []string {
	return slices.DeleteFunc(strings.Split(s, ","), func(v string) bool { return strings.TrimSpace(v) == "" })
}

// approvalRulesAnswer flashes the result and redirects to the page.
func approvalRulesAnswer(ctx *context.Context, err error, success string) {
	switch {
	case err == nil:
		ctx.Flash.Success(ctx.Tr(success))
	case errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrAlreadyExist):
		ctx.Flash.Error(err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(err)
		return
	default:
		ctx.ServerError("ApprovalRules", err)
		return
	}
	ctx.Redirect(ctx.Repo.RepoLink + "/settings/branches/slithub_approval_rules")
}

// RepoApprovalRulePost adds a rule (id 0) or changes one.
func RepoApprovalRulePost(ctx *context.Context) {
	name := ctx.FormString("name")
	// one pattern per line (a pattern may hold a comma); blank lines are dropped
	branches := slices.DeleteFunc(strings.Split(ctx.FormString("branches"), "\n"), func(v string) bool { return strings.TrimSpace(v) == "" })
	users, teams := commaList(ctx.FormString("users")), commaList(ctx.FormString("teams"))
	opts := slithub_mergerule.Options{Name: &name, Branches: &branches, Users: &users, Teams: &teams}
	if s := strings.TrimSpace(ctx.FormString("required_approvals")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			n = -1 // refused by the range rule
		}
		opts.RequiredApprovals = &n
	}
	var err error
	if id := ctx.FormInt64("id"); id != 0 {
		if opts.RequiredApprovals == nil {
			n := -1
			opts.RequiredApprovals = &n
		}
		_, err = slithub_mergerule.Update(ctx, ctx.Doer, ctx.Repo.Repository, id, opts)
	} else {
		_, err = slithub_mergerule.Create(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	}
	approvalRulesAnswer(ctx, err, "slithub.approval_rule.saved")
}

// RepoApprovalRuleDelete removes a rule.
func RepoApprovalRuleDelete(ctx *context.Context) {
	approvalRulesAnswer(ctx, slithub_mergerule.Delete(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id")), "slithub.approval_rule.deleted")
}
