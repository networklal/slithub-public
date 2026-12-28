// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/slithub/grouprole"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/auditmeta"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/validation"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_delegation "gitea.dev/services/slithub/delegation"

	"github.com/go-chi/chi/v5"
)

const (
	msgIntersection = "delegation: rule intersection: the service account lacks this right"
	msgTargets      = "delegation: rule targets: a delegated request reaches only the member's account, repositories and the granting organization"
	msgStanding     = "delegation: rule standing_access: a delegated request cannot grant lasting access"
)

// delegationPeekLimit bounds the body a delegated request may send to a route whose body names an owner (X15-11 (b)).
// shortcut: internal robustness constant (A-50), mirrors scim maxBody; no upstream API body limit binds these routes.
// Ceiling: a delegated fork, generate or transfer body above 1 MiB is refused; raise it here if such a body is real.
const delegationPeekLimit = 1 << 20

var errPeekTooLarge = errors.New("delegation: rule body: a delegated request body may not exceed 1 MiB")

func delegationError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

// DelegateSudo runs first in sudo (hook 1): a service account with a delegation grant acts for a consenting member
// of the granting organisation. It returns true when it handled the Sudo value (the doer is now the member, or the
// request was refused); false leaves the upstream rule.
func DelegateSudo(ctx *context.APIContext, name string) bool {
	if !ctx.IsSigned || ctx.Doer == nil || ctx.Doer.IsAdmin {
		return false
	}
	credential, _ := ctx.Data[middleware.ContextDataKeyAuthCredential].(string)
	sa := ctx.Doer
	member, grant, ok, err := slithub_delegation.Resolve(ctx, sa, credential, name)
	if !ok && err == nil {
		return false
	}
	if err != nil {
		delegationError(ctx, err)
		return true
	}
	member = slithub_userclass_model.Effective(ctx, member) // the member's effective class, as every signed-in doer (A-138)
	ctx.Doer = member
	ctx.Data[middleware.ContextDataKeySignedUser] = member
	ctx.Data[auditmeta.DataKeyDelegate] = auditmeta.Delegate{ID: sa.ID, Name: sa.Name, MemberID: member.ID, MemberName: member.Name, OrgID: grant.OrgID}
	return true
}

// RefuseDelegatedTarget limits a delegated request to the member's namespace and the grant subtree (hooks 2, 3):
// outside 404; on a subtree repository the permission is the intersection of member and service account; on an
// organisation or team route a write needs the service account to be an owner.
func RefuseDelegatedTarget(ctx *context.APIContext, owner *user_model.User, repo *repo_model.Repository) bool {
	d, ok := auditmeta.DelegateOf(ctx)
	if !ok || owner == nil {
		return false
	}
	p := routePattern(ctx)
	standing := repo != nil && isStandingAccess(ctx.Req.Method, p)
	if owner.ID == d.MemberID {
		if standing { // D-142: no standing access in the member's namespace either
			ctx.APIError(http.StatusForbidden, msgStanding)
			return true
		}
		return false // the member's own namespace: the consent is the grant there
	}
	if !slithub_delegation.InGrantSubtree(d.OrgID, owner.ID) {
		ctx.APIErrorNotFound()
		return true
	}
	if standing {
		ctx.APIError(http.StatusForbidden, msgStanding)
		return true
	}
	if repo != nil {
		return false // slithub: BR-GOV-02-008 (ctx.Repo.Permission is already the cut one: GetDoerRepoPermission)
	}
	sa, err := user_model.GetUserByID(ctx, d.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return true
	}
	if !organization.HasOrgOrUserVisible(ctx, owner, sa) {
		ctx.APIErrorNotFound()
		return true
	}
	if (ctx.Req.Method != http.MethodGet && ctx.Req.Method != http.MethodHead) || isOwnerRead(p) {
		if isOwner, err := grouprole.IsOwner(ctx, sa, owner.ID); err != nil {
			ctx.APIErrorInternal(err)
			return true
		} else if !isOwner {
			ctx.APIError(http.StatusForbidden, msgIntersection)
			return true
		}
	}
	return false
}

// ownerReads are the /orgs/{org} reads that need the service account to be an owner (D-141): the routes upstream or
// slithub guards with reqOrgOwnership or reqOwnerCheck, and the slithub reads of access grants and audit data.
var ownerReads = []string{
	"/hooks", "/blocks", "/actions/secrets", "/actions/variables", "/actions/runners", "/service_accounts",
	"/sso_enforcement", "/all_repo_roles", "/outside_collaborators", "/former_members", "/audit/events",
	"/audit/streams", "/invitations", "/shares", "/share_policy", "/memberships", "/installations",
	"/installation_requests",
	"/placeholders", "/deploy_tokens", "/ip_allowlist", "/sso_revocations",
}

func isOwnerRead(p string) bool {
	for _, r := range ownerReads {
		if pre := "/orgs/{org}" + r; p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// standingAccess are the repository writes (method and pattern after /repos/{username}/{reponame}) that leave a
// credential, collaborator, callback, secret, protection exception, mirror or owner after the consent ends (D-142).
var standingAccess = map[string][]string{
	http.MethodPut: {
		"/collaborators/{collaborator}", "/actions/secrets/{secretname}", "/actions/variables/{variablename}", "/teams/{team}",
		"/roles/{role}/users/{assignee}", "/roles/{role}/teams/{teamid}", "/roles/{role}/groups/{group_id}", "/roles/{role}/directory_groups",
		"/environments/{environment_name}", "/environments/{environment_name}/secrets/{secret_name}",
	},
	http.MethodPost: {
		"/keys", "/hooks", "/actions/variables/{variablename}", "/transfer", "/branch_protections", "/push_mirrors", "/push_mirrors/{name}/host_key",
		"/invitations", "/shares", "/former_collaborators/{collaborator}/reinstate", "/keys/tokens", "/deploy_tokens", "/transfer/accept",
		"/tag_protections", "/environments/{environment_name}/deployment-branch-policies",
		"/actions/runners", "/actions/runners/registration-token", "/actions/runners/{runner_id}/token",
		"/approval_rules",
	},
	http.MethodPatch: {"/hooks/{id}", "/branch_protections/*", "/roles/{role}", "/tag_protections/{id}", "/hooks/git/{id}", "/approval_rules/{id}"},
}

func isStandingAccess(method, p string) bool {
	rest, ok := strings.CutPrefix(p, "/repos/{username}/{reponame}")
	return ok && slices.Contains(standingAccess[method], rest)
}

// routePattern is the matched route pattern without /api/v1.
func routePattern(ctx *context.APIContext) string {
	if rc := chi.RouteContext(ctx); rc != nil {
		return strings.TrimPrefix(rc.RoutePattern(), "/api/v1")
	}
	return ""
}

// delegationRoutes are the untargeted routes a delegated request may use (method and pattern without /api/v1).
var delegationRoutes = map[string]string{"/user": http.MethodGet, "/version": http.MethodGet, "/user/repos": http.MethodPost}

// delegationTargeted are the route prefixes whose target hooks 2 and 3 check.
var delegationTargeted = []string{"/repos/{username}/{reponame}", "/orgs/{org}", "/teams/{teamid}"}

// peekForm binds a copy of the request body into T as the route's bind will, and restores the body for it.
func peekForm[T any](ctx *context.APIContext, tmpl T) (*T, error) {
	body, err := io.ReadAll(io.LimitReader(ctx.Req.Body, delegationPeekLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > delegationPeekLimit {
		return nil, errPeekTooLarge
	}
	ctx.Req.Body = io.NopCloser(bytes.NewReader(body))
	form, _ := middleware.BindFormAny(ctx.Req, validation.Binder(), tmpl) // binding errors: the route's bind answers 422
	ctx.Req.Body = io.NopCloser(bytes.NewReader(body))
	return form, nil
}

// bodyOwner returns the second owner that a repository route takes from the body (fork organization, generate owner,
// transfer new_owner) and whether the route has one; an empty fork organization is the member's own namespace.
func bodyOwner(ctx *context.APIContext, p, member string) (string, bool, error) {
	if ctx.Req.Method != http.MethodPost {
		return "", false, nil
	}
	switch p {
	case "/repos/{username}/{reponame}/forks":
		f, err := peekForm(ctx, api.CreateForkOption{})
		if err != nil || f.Organization == nil || *f.Organization == "" {
			return member, true, err
		}
		return *f.Organization, true, nil
	case "/repos/{username}/{reponame}/generate":
		f, err := peekForm(ctx, api.GenerateRepoOption{})
		if err != nil {
			return "", true, err
		}
		return f.Owner, true, nil
	case "/repos/{username}/{reponame}/transfer":
		f, err := peekForm(ctx, api.TransferRepoOption{})
		if err != nil {
			return "", true, err
		}
		return f.NewOwner, true, nil
	}
	return "", false, nil
}

// delegatedOwnerAllowed checks a body owner (S40 2 (2), (3), A-138): the member's own namespace passes; an
// organisation of the grant subtree passes only when the service account itself is an owner of it, as hook 3
// requires for organisation writes. It answers the refusal itself and returns false (fail closed).
func delegatedOwnerAllowed(ctx *context.APIContext, d auditmeta.Delegate, name string) bool {
	if strings.EqualFold(name, d.MemberName) {
		return true
	}
	u, err := user_model.GetUserByName(ctx, name)
	if user_model.IsErrUserNotExist(err) {
		ctx.APIError(http.StatusForbidden, msgTargets)
		return false
	} else if err != nil {
		ctx.APIErrorInternal(err)
		return false
	}
	if !slithub_delegation.InGrantSubtree(d.OrgID, u.ID) {
		ctx.APIError(http.StatusForbidden, msgTargets)
		return false
	}
	sa, err := user_model.GetUserByID(ctx, d.ID) // ctx.Doer is the member here; the right checked is the service account's
	if err != nil {
		ctx.APIErrorInternal(err)
		return false
	}
	if isOwner, err := grouprole.IsOwner(ctx, sa, u.ID); err != nil {
		ctx.APIErrorInternal(err)
		return false
	} else if !isOwner {
		ctx.APIError(http.StatusForbidden, msgIntersection)
		return false
	}
	return true
}

// RefuseUntargetedDelegation refuses (403) a delegated request on every other route, and on a repository route whose
// body names an owner outside the member's namespace and the grant subtree (hook 4).
func RefuseUntargetedDelegation(ctx *context.APIContext) {
	d, ok := auditmeta.DelegateOf(ctx)
	if !ok {
		return
	}
	p := routePattern(ctx)
	if owner, has, err := bodyOwner(ctx, p, d.MemberName); errors.Is(err, errPeekTooLarge) {
		ctx.APIError(http.StatusRequestEntityTooLarge, err.Error())
		return
	} else if err != nil {
		ctx.APIErrorInternal(err)
		return
	} else if has && !delegatedOwnerAllowed(ctx, d, owner) {
		return
	}
	if m, ok := delegationRoutes[p]; ok && m == ctx.Req.Method {
		return
	}
	for _, pre := range delegationTargeted {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return
		}
	}
	ctx.APIError(http.StatusForbidden, msgTargets)
}

func toDelegation(ctx *context.APIContext, sa *user_model.User, g *slithub_delegation_model.Grant) *api.SlithubDelegation {
	out := &api.SlithubDelegation{ServiceAccount: sa.Name}
	if g == nil {
		return out
	}
	out.Enabled = true
	t := g.CreatedUnix.AsTime().UTC()
	out.Created = &t
	if u, err := user_model.GetUserByID(ctx, g.GrantedBy); err == nil {
		out.GrantedBy = u.Name
	}
	return out
}

// GetServiceAccountDelegation returns the delegation grant of an organisation service account
func GetServiceAccountDelegation(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/service_accounts/{username}/delegation organization orgGetServiceAccountDelegation
	// ---
	// summary: Get whether an organisation service account may act for consenting members
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDelegation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	sa, g, err := slithub_delegation.GetGrant(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.PathParam("username"))
	if err != nil {
		delegationError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, toDelegation(ctx, sa, g))
}

// SetServiceAccountDelegation grants or revokes the delegation of an organisation service account
func SetServiceAccountDelegation(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/service_accounts/{username}/delegation organization orgSetServiceAccountDelegation
	// ---
	// summary: Allow or forbid an organisation service account to act for consenting members
	// consumes:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubDelegationOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	form := web.GetForm[*api.SlithubDelegationOption](ctx)
	setDelegation(ctx, form.Enabled)
}

// DeleteServiceAccountDelegation revokes the delegation of an organisation service account
func DeleteServiceAccountDelegation(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/service_accounts/{username}/delegation organization orgDeleteServiceAccountDelegation
	// ---
	// summary: Revoke the right of an organisation service account to act for members
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	setDelegation(ctx, false)
}

func setDelegation(ctx *context.APIContext, enabled bool) {
	if err := slithub_delegation.SetGrant(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.PathParam("username"), enabled); err != nil {
		delegationError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListMyDelegationConsents lists the organisations whose service accounts may act for the authenticated user
func ListMyDelegationConsents(ctx *context.APIContext) {
	// swagger:operation GET /user/delegation_consents user userListDelegationConsents
	// ---
	// summary: List the organisations whose service accounts may act for the authenticated user
	// produces:
	// - application/json
	// parameters:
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
	//     "$ref": "#/responses/SlithubDelegationConsentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_delegation.ListConsents(ctx, ctx.Doer, opts)
	if err != nil {
		delegationError(ctx, err)
		return
	}
	ctx.SetTotalCountHeader(total)
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.JSON(http.StatusOK, list)
}

// GiveDelegationConsent lets the service accounts of an organisation act for the authenticated user
func GiveDelegationConsent(ctx *context.APIContext) {
	// swagger:operation PUT /user/delegation_consents/{org} user userGiveDelegationConsent
	// ---
	// summary: Allow the service accounts of an organisation to act for the authenticated user
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	setConsent(ctx, true)
}

// WithdrawDelegationConsent withdraws the consent of the authenticated user for an organisation
func WithdrawDelegationConsent(ctx *context.APIContext) {
	// swagger:operation DELETE /user/delegation_consents/{org} user userWithdrawDelegationConsent
	// ---
	// summary: Withdraw the consent for the service accounts of an organisation
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	setConsent(ctx, false)
}

func setConsent(ctx *context.APIContext, give bool) {
	if err := slithub_delegation.SetConsent(ctx, ctx.Doer, ctx.PathParam("org"), give); err != nil {
		delegationError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
