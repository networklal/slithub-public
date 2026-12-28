// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"time"

	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_rulesuite "gitea.dev/services/slithub/rulesuite"
)

// ListRuleSuites lists the rule evaluations of a repository (BR-REPO-05-030, D8)
func ListRuleSuites(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/rulesets/rule-suites repository repoListRuleSuites
	// ---
	// summary: List the rule suites of a repository, newest first
	// description: A rule suite is one evaluation of a branch or tag rule for a ref update, with the result pass, fail or bypass. Readers of the repository's code may list them.
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: rule_name
	//   in: query
	//   description: only evaluations of the rule with this name or pattern
	//   type: string
	// - name: actor
	//   in: query
	//   description: only pushes by this login
	//   type: string
	// - name: result
	//   in: query
	//   description: only this result, pass, fail or bypass
	//   type: string
	// - name: ref
	//   in: query
	//   description: only this full ref, for example refs/heads/main
	//   type: string
	// - name: since
	//   in: query
	//   description: only evaluations at or after this time (RFC 3339)
	//   type: string
	//   format: date-time
	// - name: before
	//   in: query
	//   description: only evaluations before this time (RFC 3339)
	//   type: string
	//   format: date-time
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRuleSuiteList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	o := &slithub_rulesuite.ListOptions{
		RuleName: ctx.FormTrim("rule_name"), Actor: ctx.FormTrim("actor"), Result: ctx.FormTrim("result"), Ref: ctx.FormTrim("ref"),
	}
	if o.Result != "" && !slithub_rulesuite.ValidResult(o.Result) {
		ctx.APIError(http.StatusUnprocessableEntity, "result: must be pass, fail or bypass")
		return
	}
	for name, dst := range map[string]**time.Time{"since": &o.Since, "before": &o.Before} {
		if v := ctx.FormTrim(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				ctx.APIError(http.StatusUnprocessableEntity, name+": must be a time in RFC 3339 format")
				return
			}
			*dst = &t
		}
	}
	lo := utils.GetListOptions(ctx)
	o.Page, o.Limit = lo.Page, lo.PageSize
	list, total, err := slithub_rulesuite.List(ctx, ctx.Repo.Repository, o)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.SetLinkHeader(total, lo.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, list)
}
