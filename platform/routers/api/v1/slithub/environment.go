// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	gocontext "context"
	"net/http"

	environment_model "gitea.dev/models/slithub/environment"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	environment_service "gitea.dev/services/slithub/environment"
)

// deployment environments (contract W18-PLANS01 4.3, BR-PLANS-01-011); permission is checked in the service

func reviewersJSON(users map[int64]*user_model.User, ids []int64) []*api.SlithubEnvironmentReviewer {
	out := make([]*api.SlithubEnvironmentReviewer, 0, len(ids))
	for _, id := range ids {
		u := users[id]
		if u == nil {
			u = user_model.NewGhostUser()
		}
		out = append(out, &api.SlithubEnvironmentReviewer{Type: "User", Reviewer: &api.SlithubEnvironmentUser{ID: u.ID, Login: u.Name}})
	}
	return out
}

// environmentsJSON loads the reviewers of all the environments with one user query.
func environmentsJSON(ctx gocontext.Context, envs []*environment_model.Environment) ([]*api.SlithubEnvironment, error) {
	reviewerIDs := make([][]int64, len(envs))
	var all []int64
	for i, env := range envs {
		if env.RequireReviewers {
			ids, err := environment_model.ReviewerIDs(ctx, env.ID)
			if err != nil {
				return nil, err
			}
			reviewerIDs[i], all = ids, append(all, ids...)
		}
	}
	users, err := user_model.GetUsersMapByIDs(ctx, all)
	if err != nil {
		return nil, err
	}
	list := make([]*api.SlithubEnvironment, 0, len(envs))
	for i, env := range envs {
		out := &api.SlithubEnvironment{
			ID: env.ID, Name: env.Name, Created: env.CreatedUnix.AsTime().UTC(), Updated: env.UpdatedUnix.AsTime().UTC(),
			ProtectionRules: []*api.SlithubProtectionRule{},
		}
		if env.RequireReviewers {
			reviewers := reviewersJSON(users, reviewerIDs[i])
			out.ProtectionRules = append(out.ProtectionRules, &api.SlithubProtectionRule{Type: "required_reviewers", Reviewers: &reviewers})
		}
		if env.BranchPolicy != environment_model.PolicyAll {
			out.ProtectionRules = append(out.ProtectionRules, &api.SlithubProtectionRule{Type: "branch_policy"})
			out.DeploymentBranchPolicy = &api.SlithubDeploymentBranchPolicy{
				ProtectedBranches:    env.BranchPolicy == environment_model.PolicyProtected,
				CustomBranchPolicies: env.BranchPolicy == environment_model.PolicyCustom,
			}
		}
		list = append(list, out)
	}
	return list, nil
}

func environmentRef(env *environment_model.Environment) *api.SlithubEnvironmentRef {
	return &api.SlithubEnvironmentRef{ID: env.ID, Name: env.Name}
}

func branchJSON(b *environment_model.Branch) *api.SlithubBranchPolicy {
	return &api.SlithubBranchPolicy{ID: b.ID, Name: b.Name, Type: "branch"}
}

func pathEnvironment(ctx *context.APIContext) (*environment_model.Environment, bool) {
	env, err := environment_service.Get(ctx, ctx.Repo.Repository, ctx.PathParam("environment_name"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return nil, false
	}
	return env, true
}

func writeEnvironment(ctx *context.APIContext, env *environment_model.Environment) {
	out, err := environmentsJSON(ctx, []*environment_model.Environment{env})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, out[0])
}

func noContent(ctx *context.APIContext, err error) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListEnvironments lists the deployment environments of a repository
func ListEnvironments(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/environments repository repoListEnvironments
	// ---
	// summary: List the deployment environments
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubEnvironmentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	list, total, err := environment_model.List(ctx, ctx.Repo.Repository.ID, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	items, err := environmentsJSON(ctx, list)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := &api.SlithubEnvironmentList{TotalCount: total, Environments: items}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

// GetEnvironment returns one deployment environment
func GetEnvironment(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/environments/{environment_name} repository repoGetEnvironment
	// ---
	// summary: Get a deployment environment
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubEnvironment"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	env, ok := pathEnvironment(ctx)
	if ok {
		writeEnvironment(ctx, env)
	}
}

// PutEnvironment creates or replaces a deployment environment
func PutEnvironment(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/environments/{environment_name} repository repoPutEnvironment
	// ---
	// summary: Create or replace a deployment environment
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubEnvironmentOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubEnvironment"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	env, err := environment_service.Put(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"), web.GetForm[*api.SlithubEnvironmentOption](ctx))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	writeEnvironment(ctx, env)
}

// DeleteEnvironment deletes a deployment environment
func DeleteEnvironment(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/environments/{environment_name} repository repoDeleteEnvironment
	// ---
	// summary: Delete a deployment environment
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	noContent(ctx, environment_service.Delete(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name")))
}

// ListBranchPolicies lists the branch name patterns of an environment
func ListBranchPolicies(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies repository repoListBranchPolicies
	// ---
	// summary: List the deployment branch policies
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBranchPolicyList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	env, ok := pathEnvironment(ctx)
	if !ok {
		return
	}
	list, err := environment_model.Branches(ctx, env.ID)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	out := &api.SlithubBranchPolicyList{TotalCount: int64(len(list)), BranchPolicies: []*api.SlithubBranchPolicy{}}
	for _, b := range util.PaginateSlice(list, opts.Page, opts.PageSize) {
		out.BranchPolicies = append(out.BranchPolicies, branchJSON(b))
	}
	ctx.SetLinkHeader(out.TotalCount, opts.PageSize)
	ctx.SetTotalCountHeader(out.TotalCount)
	ctx.JSON(http.StatusOK, out)
}

// GetBranchPolicy returns one branch name pattern
func GetBranchPolicy(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies/{branch_policy_id} repository repoGetBranchPolicy
	// ---
	// summary: Get a deployment branch policy
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: branch_policy_id
	//   in: path
	//   type: integer
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBranchPolicy"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	env, ok := pathEnvironment(ctx)
	if !ok {
		return
	}
	b, err := environment_service.GetBranch(ctx, env, ctx.PathParamInt64("branch_policy_id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, branchJSON(b))
}

// AddBranchPolicy adds a branch name pattern
func AddBranchPolicy(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies repository repoAddBranchPolicy
	// ---
	// summary: Add a deployment branch policy
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubBranchPolicyOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBranchPolicy"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubBranchPolicyOption](ctx)
	b, err := environment_service.AddBranch(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"), form.Name, form.Type)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, branchJSON(b))
}

// DeleteBranchPolicy deletes a branch name pattern
func DeleteBranchPolicy(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies/{branch_policy_id} repository repoDeleteBranchPolicy
	// ---
	// summary: Delete a deployment branch policy
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: branch_policy_id
	//   in: path
	//   type: integer
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	noContent(ctx, environment_service.DeleteBranch(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"), ctx.PathParamInt64("branch_policy_id")))
}

// ListEnvironmentSecrets lists the secret names of an environment
func ListEnvironmentSecrets(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/environments/{environment_name}/secrets repository repoListEnvironmentSecrets
	// ---
	// summary: List the environment secret names
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubEnvironmentSecretList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	list, err := environment_service.ListSecrets(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	out := &api.SlithubEnvironmentSecretList{TotalCount: int64(len(list)), Secrets: []*api.SlithubEnvironmentSecret{}}
	for _, s := range util.PaginateSlice(list, opts.Page, opts.PageSize) {
		out.Secrets = append(out.Secrets, &api.SlithubEnvironmentSecret{Name: s.Name, Created: s.CreatedUnix.AsTime().UTC(), Updated: s.UpdatedUnix.AsTime().UTC()})
	}
	ctx.SetLinkHeader(out.TotalCount, opts.PageSize)
	ctx.SetTotalCountHeader(out.TotalCount)
	ctx.JSON(http.StatusOK, out)
}

// SetEnvironmentSecret creates or replaces an environment secret
func SetEnvironmentSecret(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/environments/{environment_name}/secrets/{secret_name} repository repoSetEnvironmentSecret
	// ---
	// summary: Create or replace an environment secret
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: secret_name
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubEnvironmentSecretOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/empty"
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	created, err := environment_service.SetSecret(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"), ctx.PathParam("secret_name"), web.GetForm[*api.SlithubEnvironmentSecretOption](ctx).Value)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(util.Iif(created, http.StatusCreated, http.StatusNoContent))
}

// DeleteEnvironmentSecret deletes an environment secret
func DeleteEnvironmentSecret(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/environments/{environment_name}/secrets/{secret_name} repository repoDeleteEnvironmentSecret
	// ---
	// summary: Delete an environment secret
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: environment_name
	//   in: path
	//   type: string
	//   required: true
	// - name: secret_name
	//   in: path
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	noContent(ctx, environment_service.DeleteSecret(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParam("environment_name"), ctx.PathParam("secret_name")))
}

// ListPendingDeployments lists the environments a run waits for
func ListPendingDeployments(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/actions/runs/{run}/pending_deployments repository repoListPendingDeployments
	// ---
	// summary: List the pending deployments of a run
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: run
	//   in: path
	//   type: integer
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubPendingDeploymentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	list, err := environment_service.Pending(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("run"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := make([]*api.SlithubPendingDeployment, 0, len(list))
	var all []int64
	for _, p := range list {
		all = append(all, p.ReviewerIDs...)
	}
	users, err := user_model.GetUsersMapByIDs(ctx, all)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	for _, p := range list {
		reviewers := reviewersJSON(users, p.ReviewerIDs)
		out = append(out, &api.SlithubPendingDeployment{Environment: environmentRef(p.Environment), CurrentUserCanApprove: p.CanApprove, Reviewers: reviewers})
	}
	ctx.JSON(http.StatusOK, out)
}

// ReviewPendingDeployments approves or rejects pending deployments
func ReviewPendingDeployments(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/actions/runs/{run}/pending_deployments repository repoReviewPendingDeployments
	// ---
	// summary: Approve or reject pending deployments
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: run
	//   in: path
	//   type: integer
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubReviewDeploymentsOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDeploymentReviewList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubReviewDeploymentsOption](ctx)
	list, err := environment_service.Review(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("run"), form.EnvironmentIDs, form.State, form.Comment)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := make([]*api.SlithubDeploymentReview, 0, len(list))
	for _, r := range list {
		out = append(out, &api.SlithubDeploymentReview{
			Environment: environmentRef(r.Environment), State: r.Review.State, Comment: r.Review.Comment,
			User: &api.SlithubEnvironmentUser{ID: ctx.Doer.ID, Login: ctx.Doer.Name}, Created: r.Review.CreatedUnix.AsTime().UTC(),
		})
	}
	ctx.JSON(http.StatusOK, out)
}
