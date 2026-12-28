// Copyright 2015 The Gogs Authors. All rights reserved.
// Copyright 2016 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package v1 Gitea API
//
// This documentation describes the Gitea API.
//
//	Schemes: https, http
//	License: MIT http://opensource.org/licenses/MIT
//
//	Consumes:
//	- application/json
//
//	Produces:
//	- application/json
//
//	Security:
//	- BasicAuth :
//	- Token :
//	- AccessToken :
//	- AuthorizationHeaderToken :
//	- SudoParam :
//	- SudoHeader :
//	- TOTPHeader :
//
//	SecurityDefinitions:
//	BasicAuth:
//	     type: basic
//	Token:
//	     type: apiKey
//	     name: token
//	     in: query
//	     description: This authentication option is deprecated for removal in Gitea 1.23. Please use AuthorizationHeaderToken instead.
//	AccessToken:
//	     type: apiKey
//	     name: access_token
//	     in: query
//	     description: This authentication option is deprecated for removal in Gitea 1.23. Please use AuthorizationHeaderToken instead.
//	AuthorizationHeaderToken:
//	     type: apiKey
//	     name: Authorization
//	     in: header
//	     description: API tokens must be prepended with "token" followed by a space.
//	SudoParam:
//	     type: apiKey
//	     name: sudo
//	     in: query
//	     description: Sudo API request as the user provided as the key. Admin privileges are required.
//	SudoHeader:
//	     type: apiKey
//	     name: Sudo
//	     in: header
//	     description: Sudo API request as the user provided as the key. Admin privileges are required.
//	TOTPHeader:
//	     type: apiKey
//	     name: X-GITEA-OTP
//	     in: header
//	     description: Must be used in combination with BasicAuth if two-factor authentication is enabled.
//
// swagger:meta
package v1

import (
	gocontext "context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion" // slithub: BR-REPO-01-027
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/httplib"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/pendingrepo" // slithub: BR-REPO-01-027
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/validation"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/routers/api/v1/activitypub"
	"gitea.dev/routers/api/v1/admin"
	"gitea.dev/routers/api/v1/misc"
	"gitea.dev/routers/api/v1/notify"
	"gitea.dev/routers/api/v1/org"
	"gitea.dev/routers/api/v1/packages"
	"gitea.dev/routers/api/v1/repo"
	"gitea.dev/routers/api/v1/settings"
	"gitea.dev/routers/api/v1/shared"
	slithub "gitea.dev/routers/api/v1/slithub"           // slithub: 0012
	slithub_scim "gitea.dev/routers/api/v1/slithub/scim" // slithub: BR-IAM-03-015
	"gitea.dev/routers/api/v1/token"
	"gitea.dev/routers/api/v1/user"
	"gitea.dev/routers/common"
	"gitea.dev/services/actions"
	"gitea.dev/services/audit"
	"gitea.dev/services/auth"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"   // slithub: BR-ADMIN-09-001
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce" // slithub: BR-IAM-03-008
	slithub_userclass "gitea.dev/services/slithub/userclass"   // slithub: BR-IAM-04-026

	_ "gitea.dev/routers/api/v1/swagger" // for swagger generation

	chi_middleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

func sudo() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		sudo := ctx.FormString("sudo")
		if len(sudo) == 0 {
			sudo = ctx.Req.Header.Get("Sudo")
		}

		if len(sudo) > 0 {
			if slithub.RefuseInstanceOwnerSudo(ctx) { // slithub: BR-IAM-04-017
				return // slithub: BR-IAM-04-017
			} // slithub: BR-IAM-04-017
			if slithub.DelegateSudo(ctx, sudo) { // slithub: BR-GOV-02-008
				return // slithub: BR-GOV-02-008
			} // slithub: BR-GOV-02-008
			if ctx.IsSigned && ctx.Doer.IsAdmin {
				if slithub_scim.RefuseSudo(ctx) { // slithub: BR-IAM-03-018
					return // slithub: BR-IAM-03-018
				} // slithub: BR-IAM-03-018
				if !slithub.AdminTwoFactorOK(ctx) { // slithub: NFR-015
					return // slithub: NFR-015
				} // slithub: NFR-015
				user, err := user_model.GetUserByName(ctx, sudo)
				if err != nil {
					if user_model.IsErrUserNotExist(err) {
						ctx.APIErrorNotFound()
					} else {
						ctx.APIErrorInternal(err)
					}
					return
				}
				log.Trace("Sudo from (%s) to: %s", ctx.Doer.Name, user.Name)

				audit.Record(ctx, audit_model.UserImpersonation, user)

				ctx.Doer = user
				// keep the audit actor in step with the effective doer, and keep the admin attached to it
				ctx.Data[middleware.ContextDataKeyImpersonator] = ctx.Data[middleware.ContextDataKeySignedUser]
				ctx.Data[middleware.ContextDataKeySignedUser] = user
			} else {
				ctx.JSON(http.StatusForbidden, map[string]string{
					"message": "Only administrators allowed to sudo.",
				})
				return
			}
		}
	}
}

func repoAssignment() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		userName := ctx.PathParam("username")
		repoName := ctx.PathParam("reponame")

		var (
			owner *user_model.User
			err   error
		)

		// Check if the user is the same as the repository owner.
		if ctx.IsSigned && strings.EqualFold(ctx.Doer.LowerName, userName) {
			owner = ctx.Doer
		} else {
			owner, err = user_model.GetUserByName(ctx, userName)
			if err != nil {
				if user_model.IsErrUserNotExist(err) {
					if redirectUserID, err := user_model.LookupUserRedirect(ctx, userName); err == nil {
						context.RedirectToUser(ctx.Base, ctx.Doer, userName, redirectUserID)
					} else if user_model.IsErrUserRedirectNotExist(err) {
						ctx.APIErrorNotFound()
					} else {
						ctx.APIErrorInternal(err)
					}
				} else {
					ctx.APIErrorInternal(err)
				}
				return
			}
		}
		ctx.Repo.Owner = owner
		ctx.ContextUser = owner

		// Get repository.
		repo, err := repo_model.GetRepositoryByName(ctx, owner.ID, repoName)
		if repo_model.IsErrRepoNotExist(err) && pendingrepo.APIAllowed(ctx.Req.Method, ctx.Req.URL.Path, ctx.PathParam("username"), ctx.PathParam("reponame")) { // slithub: BR-REPO-01-027
			if id, _ := slithub_repodeletion_model.PendingIDByName(ctx, owner.ID, repoName); id != 0 { // slithub: BR-REPO-01-027
				if pending, perr := repo_model.GetRepositoryByID(ctx, id); perr == nil { // slithub: BR-REPO-01-027
					pending.IsArchived, ctx.Data["SlithubPendingDeletion"] = true, true // slithub: BR-REPO-01-027: in memory only, never saved
					repo, err = pending, nil                                            // slithub: BR-REPO-01-027
				} // slithub: BR-REPO-01-027
			} // slithub: BR-REPO-01-027
		} // slithub: BR-REPO-01-027
		if err != nil {
			if repo_model.IsErrRepoNotExist(err) {
				redirectRepoID, err := repo_model.LookupRedirect(ctx, owner.ID, repoName)
				if err == nil && context.RedirectToRepo(ctx.Base, ctx.Doer, redirectRepoID) { // slithub: BR-REPO-01-029
					return // slithub: BR-REPO-01-029
				} // slithub: BR-REPO-01-029
				if err == nil || repo_model.IsErrRedirectNotExist(err) { // slithub: BR-REPO-01-029
					ctx.APIErrorNotFound()
				} else {
					ctx.APIErrorInternal(err)
				}
			} else {
				ctx.APIErrorInternal(err)
			}
			return
		}

		repo.Owner = owner
		ctx.Repo.Repository = repo

		{
			needTwoFactor, err := doerNeedTwoFactorAuth(ctx, ctx.Doer)
			if err != nil {
				ctx.APIErrorInternal(err)
				return
			}
			if needTwoFactor {
				ctx.Repo.Permission = access_model.PermissionNoAccess()
			} else {
				ctx.Repo.Permission, err = access_model.GetDoerRepoPermission(ctx, repo, ctx.Doer)
				if err != nil {
					ctx.APIErrorInternal(err)
					return
				}
			}
		}

		if ctx.Data["SlithubPendingDeletion"] != nil && !ctx.Repo.Permission.IsAdmin() { // slithub: BR-REPO-01-027
			ctx.APIErrorNotFound() // slithub: BR-REPO-01-027
			return                 // slithub: BR-REPO-01-027
		} // slithub: BR-REPO-01-027
		if !ctx.Repo.Permission.HasAnyUnitAccessOrPublicAccess() {
			ctx.APIErrorNotFound()
			return
		}

		if !ctx.TokenCanAccessRepo(repo) {
			ctx.APIErrorNotFound()
			return
		}
		if slithub.RefuseTokenTarget(ctx, repo.Owner, repo) { // slithub: BR-IAM-05-003
			return // slithub: BR-IAM-05-003
		} // slithub: BR-IAM-05-003
		if slithub.RefuseDelegatedTarget(ctx, repo.Owner, repo) { // slithub: BR-GOV-02-008
			return // slithub: BR-GOV-02-008
		} // slithub: BR-GOV-02-008
		if r := slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: repo.OwnerID}); r != nil { // slithub: BR-IAM-03-008
			ctx.APIError(r.Code, r.Message) // slithub: BR-IAM-03-008
			return                          // slithub: BR-IAM-03-008
		} // slithub: BR-IAM-03-008
		if slithub_userclass.RefuseClassWrite(ctx, repo, ctx.Doer, ctx.Req.Method) { // slithub: BR-IAM-04-026
			ctx.APIError(http.StatusForbidden, "auditors have read-only access to this repository") // slithub: BR-IAM-04-026
			return                                                                                  // slithub: BR-IAM-04-026
		} // slithub: BR-IAM-04-026
	}
}

func doerNeedTwoFactorAuth(ctx gocontext.Context, doer *user_model.User) (bool, error) {
	return slithub.DoerNeedTwoFactorAuth(ctx, doer) // slithub: BR-IAM-01-024
}

func reqPackageAccess(accessMode perm.AccessMode) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if ctx.Package.AccessMode < accessMode && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should have specific permission or be a site admin")
			return
		}
	}
}

func checkTokenPublicOnly() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.PublicOnly {
			return
		}

		requiredScopeCategories, ok := ctx.Data["requiredScopeCategories"].([]auth_model.AccessTokenScopeCategory)
		if !ok || len(requiredScopeCategories) == 0 {
			return
		}

		for _, category := range requiredScopeCategories {
			switch category {
			case auth_model.AccessTokenScopeCategoryRepository:
				if !ctx.TokenCanAccessRepo(ctx.Repo.Repository) {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public repos")
					return
				}
			case auth_model.AccessTokenScopeCategoryIssue:
				if !ctx.TokenCanAccessRepo(ctx.Repo.Repository) {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public issues")
					return
				}
			case auth_model.AccessTokenScopeCategoryOrganization:
				orgPrivate := ctx.Org.Organization != nil && !ctx.Org.Organization.Visibility.IsPublic()
				userOrgPrivate := ctx.ContextUser != nil && ctx.ContextUser.IsOrganization() && !ctx.ContextUser.Visibility.IsPublic()
				if orgPrivate || userOrgPrivate {
					owner := ctx.ContextUser // slithub: BR-IAM-04-001
					if orgPrivate {          // slithub: BR-IAM-04-001
						owner = ctx.Org.Organization.AsUser() // slithub: BR-IAM-04-001
					} // slithub: BR-IAM-04-001
					if !organization.HasOrgOrUserVisible(ctx, owner, ctx.Doer) { // the answer of a missing name // slithub: BR-IAM-04-001
						if orgPrivate { // slithub: BR-IAM-04-001
							ctx.APIErrorNotFound() // slithub: BR-IAM-04-001
						} else { // slithub: BR-IAM-04-001
							ctx.APIError(http.StatusNotFound, user_model.ErrUserRedirectNotExist{Name: strings.ToLower(ctx.PathParam("username"))}.Error()) // slithub: BR-IAM-04-001
						} // slithub: BR-IAM-04-001
						return // slithub: BR-IAM-04-001
					} // slithub: BR-IAM-04-001
					ctx.APIError(http.StatusForbidden, "token scope is limited to public orgs")
					return
				}
			case auth_model.AccessTokenScopeCategoryUser:
				if ctx.ContextUser != nil && ctx.ContextUser.IsTokenAccessAllowed() && !ctx.ContextUser.Visibility.IsPublic() {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public users")
					return
				}
			case auth_model.AccessTokenScopeCategoryActivityPub:
				if ctx.ContextUser != nil && ctx.ContextUser.IsTokenAccessAllowed() && !ctx.ContextUser.Visibility.IsPublic() {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public activitypub")
					return
				}
			case auth_model.AccessTokenScopeCategoryNotification:
				if !ctx.TokenCanAccessRepo(ctx.Repo.Repository) {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public notifications")
					return
				}
			case auth_model.AccessTokenScopeCategoryPackage:
				// a public-only token must not reach limited-visibility owners either,
				// matching the org/user public-only enforcement above
				if ctx.Package != nil && !ctx.Package.Owner.Visibility.IsPublic() {
					ctx.APIError(http.StatusForbidden, "token scope is limited to public packages")
					return
				}
			}
		}
	}
}

func rejectPublicOnly() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.PublicOnly {
			return
		}

		ctx.APIError(http.StatusForbidden, "this endpoint is not available for public-only tokens")
	}
}

func authenticatedUserAsContextUser(allowSystemUser bool) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		isIndividualOrBot := ctx.Doer.IsIndividual() || ctx.Doer.IsTypeBot()
		isSystem := ctx.Doer.ID < 0
		if !isIndividualOrBot || isSystem && !allowSystemUser {
			ctx.APIError(http.StatusForbidden, "this endpoint is only available for individual user or bot accounts")
			return
		}
		ctx.ContextUser = ctx.Doer
	}
}

// if a token is being used for auth, we check that it contains the required scope
// if a token is not being used, reqToken will enforce other sign in methods
func tokenRequiresScopes(requiredScopeCategories ...auth_model.AccessTokenScopeCategory) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		// no scope required
		if len(requiredScopeCategories) == 0 {
			return
		}

		// Need OAuth2 token to be present.
		scope, scopeExists := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
		if !scopeExists {
			return
		}

		// use the http method to determine the access level
		requiredScopeLevel := auth_model.Read
		if ctx.Req.Method == http.MethodPost || ctx.Req.Method == http.MethodPut || ctx.Req.Method == http.MethodPatch || ctx.Req.Method == http.MethodDelete {
			requiredScopeLevel = auth_model.Write
		}

		// get the required scope for the given access level and category
		requiredScopes := auth_model.GetRequiredScopes(requiredScopeLevel, requiredScopeCategories...)
		slithub.SetScopeHeaders(ctx, scope, requiredScopes) // slithub: BR-API-04-028
		allow, err := scope.HasScope(requiredScopes...)
		if err != nil {
			ctx.APIError(http.StatusForbidden, "checking scope failed: "+err.Error())
			return
		}

		if !allow {
			ctx.APIError(http.StatusForbidden, fmt.Sprintf("token does not have at least one of required scope(s), required=%v, token scope=%v", requiredScopes, scope))
			return
		}

		ctx.Data["requiredScopeCategories"] = requiredScopeCategories

		// check if scope only applies to public resources
		publicOnly, err := scope.PublicOnly()
		if err != nil {
			ctx.APIError(http.StatusForbidden, "parsing public resource scope failed: "+err.Error())
			return
		}

		// assign to true so that those searching should only filter public repositories/users/organizations
		ctx.PublicOnly = publicOnly
	}
}

// Contexter middleware already checks token for user sign in process.
func reqToken() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		// if a real user is signed in, or the user is from a Actions task, we are good
		if ctx.IsSigned {
			return
		}
		ctx.APIError(http.StatusUnauthorized, "token is required")
	}
}

func reqExploreSignIn() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if (setting.Service.RequireSignInViewStrict || setting.Service.Explore.RequireSigninView) && !ctx.IsSigned {
			ctx.APIError(http.StatusUnauthorized, "you must be signed in to search for users")
		}
	}
}

func reqUsersExploreEnabled() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if setting.Service.Explore.DisableUsersPage {
			ctx.APIErrorNotFound()
		}
	}
}

func reqBasicOrRevProxyAuth() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if ctx.IsSigned && setting.Service.EnableReverseProxyAuthAPI && ctx.Data["AuthedMethod"] == auth.ReverseProxyMethodName {
			return
		}
		if !ctx.IsBasicAuth {
			ctx.APIError(http.StatusUnauthorized, "auth required")
			return
		}
	}
}

// reqSiteAdmin user should be the site admin
func reqSiteAdmin() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should be the site admin")
			return
		}
	}
}

// reqOwner user should be the owner of the repo or site admin.
func reqOwner() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.Repo.Permission.IsOwner() && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should be the owner of the repo")
			return
		}
	}
}

func reqRepoDangerZone() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !access_model.CanDoerManageRepoDangerZone(ctx, ctx.Doer, ctx.Repo.Repository, &ctx.Repo.Permission) {
			ctx.APIError(http.StatusForbidden, "user has no permission to manage the danger zone")
			return
		}
	}
}

// reqSelfOrAdmin doer should be the same as the contextUser or site admin
func reqSelfOrAdmin() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.IsUserSiteAdmin() && ctx.ContextUser != ctx.Doer {
			ctx.APIError(http.StatusForbidden, "doer should be the site admin or be same as the contextUser")
			return
		}
	}
}

// reqAdmin user should be an owner or a collaborator with admin write of a repository, or site admin
func reqAdmin() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.IsUserRepoAdmin() && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should be an owner or a collaborator with admin write of a repository")
			return
		}
	}
}

// reqRepoWriter user should have a permission to write to a repo, or be a site admin
func reqRepoWriter(unitTypes ...unit.Type) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.IsUserRepoWriter(unitTypes) && !ctx.IsUserRepoAdmin() && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should have a permission to write to a repo")
			return
		}
	}
}

// reqRepoReader user should have specific read permission or be a repo admin or a site admin
func reqRepoReader(unitType unit.Type) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.Repo.Permission.CanRead(unitType) && !ctx.IsUserRepoAdmin() && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should have specific read permission or be a repo admin or a site admin")
			return
		}
	}
}

// reqAnyRepoReader user should have any permission to read repository or permissions of site admin
func reqAnyRepoReader() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.Repo.Permission.HasAnyUnitAccess() && !ctx.IsUserSiteAdmin() {
			ctx.APIError(http.StatusForbidden, "user should have any permission to read repository or permissions of site admin")
			return
		}
	}
}

// reqOrgOwnership user should be an organization owner, or a site admin
func reqOrgOwnership() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if rejectPublicOnly()(ctx); ctx.Written() { // org ownership reaches the org's private repos (hooks, teams, secrets)
			return
		}
		if ctx.IsUserSiteAdmin() {
			return
		}

		var orgID int64
		if ctx.Org.Organization != nil {
			orgID = ctx.Org.Organization.ID
		} else if ctx.Org.Team != nil {
			orgID = ctx.Org.Team.OrgID
		} else {
			setting.PanicInDevOrTesting("reqOrgOwnership: unprepared context")
			ctx.APIErrorInternal(errors.New("reqOrgOwnership: unprepared context"))
			return
		}

		isOwner, err := organization.IsOrganizationOwner(ctx, orgID, ctx.Doer.ID)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		} else if !isOwner {
			if ctx.Org.Organization != nil {
				ctx.APIError(http.StatusForbidden, "Must be an organization owner")
			} else {
				ctx.APIErrorNotFound()
			}
			return
		}
	}
}

// reqOrgVisible requires the organization to be visible to the doer, or a site admin
func reqOrgVisible() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if ctx.Org.Organization == nil {
			setting.PanicInDevOrTesting("reqOrgVisible: unprepared context")
			ctx.APIErrorInternal(errors.New("reqOrgVisible: unprepared context"))
			return
		}
		if !organization.HasOrgOrUserVisible(ctx, ctx.Org.Organization.AsUser(), ctx.Doer) {
			ctx.APIErrorNotFound()
			return
		}
	}
}

func teamAccessPrivileged(ctx *context.APIContext) (orgID int64, privileged, ok bool) {
	if ctx.IsUserSiteAdmin() {
		return 0, true, true
	}
	if ctx.Org.Team == nil {
		setting.PanicInDevOrTesting("teamAccess: unprepared context")
		ctx.APIErrorInternal(errors.New("teamAccess: unprepared context"))
		return 0, false, false
	}

	orgID = ctx.Org.Team.OrgID
	isOwner, err := organization.IsOrganizationOwner(ctx, orgID, ctx.Doer.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return 0, false, false
	} else if isOwner {
		return orgID, true, true
	}

	isTeamMember, err := organization.IsTeamMember(ctx, orgID, ctx.Org.Team.ID, ctx.Doer.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return 0, false, false
	}
	return orgID, isTeamMember, true
}

func denyNonTeamMember(ctx *context.APIContext, orgID int64) {
	isOrgMember, err := organization.IsOrganizationMember(ctx, orgID, ctx.Doer.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
	} else if isOrgMember {
		ctx.APIError(http.StatusForbidden, "Must be a team member")
	} else {
		ctx.APIErrorNotFound()
	}
}

// reqTeamReadAccess allows callers who can list the team to read its metadata.
// Non-members are admitted by the team's visibility tier and parent org visibility.
// Not sufficient for mutations — use reqOrgOwnership() or reqTeamMembership() for those.
func reqTeamReadAccess() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		orgID, privileged, ok := teamAccessPrivileged(ctx)
		if !ok || privileged {
			return
		}
		if ctx.Org.Organization == nil {
			setting.PanicInDevOrTesting("reqTeamReadAccess: organization not loaded")
			ctx.APIErrorInternal(errors.New("reqTeamReadAccess: organization not loaded"))
			return
		}

		visible, err := ctx.Org.Team.CanNonMemberReadMeta(ctx, ctx.Org.Organization.AsUser(), ctx.Doer)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		if !visible {
			// Not admitted by visibility: 403 for org members, 404 otherwise.
			denyNonTeamMember(ctx, orgID)
		}
	}
}

// reqTeamMembership user should be a team member, or a site admin
func reqTeamMembership() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		orgID, privileged, ok := teamAccessPrivileged(ctx)
		if !ok || privileged {
			return
		}
		denyNonTeamMember(ctx, orgID)
	}
}

// reqOrgMembership user should be an organization member, or a site admin
func reqOrgMembership() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if ctx.IsUserSiteAdmin() {
			return
		}

		var orgID int64
		if ctx.Org.Organization != nil {
			orgID = ctx.Org.Organization.ID
		} else if ctx.Org.Team != nil {
			orgID = ctx.Org.Team.OrgID
		} else {
			setting.PanicInDevOrTesting("reqOrgMembership: unprepared context")
			ctx.APIErrorInternal(errors.New("reqOrgMembership: unprepared context"))
			return
		}

		if isMember, err := organization.IsOrganizationMember(ctx, orgID, ctx.Doer.ID); err != nil {
			ctx.APIErrorInternal(err)
			return
		} else if !isMember {
			if ctx.Org.Organization != nil {
				ctx.APIError(http.StatusForbidden, "Must be an organization member")
			} else {
				ctx.APIErrorNotFound()
			}
			return
		}
	}
}

func reqGitHook() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if !ctx.Doer.CanEditGitHook() {
			ctx.APIError(http.StatusForbidden, "must be allowed to edit Git hooks")
			return
		}
	}
}

// reqWebhooksEnabled requires webhooks to be enabled by admin.
func reqWebhooksEnabled() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if setting.DisableWebhooks {
			ctx.APIError(http.StatusForbidden, "webhooks disabled by administrator")
			return
		}
	}
}

// reqStarsEnabled requires Starring to be enabled in the config.
func reqStarsEnabled() func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		if setting.Repository.DisableStars {
			ctx.APIError(http.StatusForbidden, "stars disabled by administrator")
			return
		}
	}
}

func orgAssignment(args ...bool) func(ctx *context.APIContext) {
	var (
		assignOrg  bool
		assignTeam bool
	)
	if len(args) > 0 {
		assignOrg = args[0]
	}
	if len(args) > 1 {
		assignTeam = args[1]
	}
	return func(ctx *context.APIContext) {
		ctx.Org = new(context.APIOrganization)

		var err error
		if assignOrg {
			ctx.Org.Organization, err = organization.GetOrgByName(ctx, ctx.PathParam("org"))
			if err != nil {
				if organization.IsErrOrgNotExist(err) {
					redirectUserID, err := user_model.LookupUserRedirect(ctx, ctx.PathParam("org"))
					if err == nil {
						context.RedirectToUser(ctx.Base, ctx.Doer, ctx.PathParam("org"), redirectUserID)
					} else if user_model.IsErrUserRedirectNotExist(err) {
						ctx.APIErrorNotFound()
					} else {
						ctx.APIErrorInternal(err)
					}
				} else {
					ctx.APIErrorInternal(err)
				}
				return
			}
			ctx.ContextUser = ctx.Org.Organization.AsUser()
		}

		if assignTeam {
			ctx.Org.Team, err = organization.GetTeamByID(ctx, ctx.PathParamInt64("teamid"))
			if err != nil {
				if organization.IsErrTeamNotExist(err) {
					ctx.APIErrorNotFound()
				} else {
					ctx.APIErrorInternal(err)
				}
				return
			}
			if ctx.Org.Organization == nil {
				ctx.Org.Organization, err = organization.GetOrgByID(ctx, ctx.Org.Team.OrgID)
				if err != nil {
					if organization.IsErrOrgNotExist(err) {
						ctx.APIErrorNotFound()
					} else {
						ctx.APIErrorInternal(err)
					}
					return
				}
			}
		}
		if ctx.Org.Organization != nil && slithub.RefuseTokenTarget(ctx, ctx.Org.Organization.AsUser(), nil) { // slithub: BR-IAM-05-008
			return // slithub: BR-IAM-05-008
		} // slithub: BR-IAM-05-008
		if ctx.Org.Organization != nil && slithub.RefuseDelegatedTarget(ctx, ctx.Org.Organization.AsUser(), nil) { // slithub: BR-GOV-02-008
			return // slithub: BR-GOV-02-008
		} // slithub: BR-GOV-02-008
		if ctx.Org.Organization != nil { // slithub: BR-IAM-03-008
			if r := slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: ctx.Org.Organization.ID, Path: ctx.Req.URL.Path, Conceal: true}); r != nil { // slithub: BR-IAM-03-008 BR-ORG-04-018
				if r.Hidden { // slithub: BR-ORG-04-018
					ctx.APIErrorNotFound() // slithub: BR-ORG-04-018
					return                 // slithub: BR-ORG-04-018
				} // slithub: BR-ORG-04-018
				ctx.APIError(r.Code, r.Message) // slithub: BR-IAM-03-008
				return                          // slithub: BR-IAM-03-008
			} // slithub: BR-IAM-03-008
		} // slithub: BR-IAM-03-008
	}
}

func mustEnableIssues(ctx *context.APIContext) {
	if !ctx.Repo.Permission.CanRead(unit.TypeIssues) {
		if log.IsTrace() {
			if ctx.IsSigned {
				log.Trace("Permission Denied: User %-v cannot read %-v in Repo %-v\n"+
					"User in Repo has Permissions: %-+v",
					ctx.Doer,
					unit.TypeIssues,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			} else {
				log.Trace("Permission Denied: Anonymous user cannot read %-v in Repo %-v\n"+
					"Anonymous user in Repo has Permissions: %-+v",
					unit.TypeIssues,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			}
		}
		ctx.APIErrorNotFound()
		return
	}
}

func mustAllowPulls(ctx *context.APIContext) {
	if !(ctx.Repo.Repository.CanEnablePulls() && ctx.Repo.Permission.CanRead(unit.TypePullRequests)) {
		if ctx.Repo.Repository.CanEnablePulls() && log.IsTrace() {
			if ctx.IsSigned {
				log.Trace("Permission Denied: User %-v cannot read %-v in Repo %-v\n"+
					"User in Repo has Permissions: %-+v",
					ctx.Doer,
					unit.TypePullRequests,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			} else {
				log.Trace("Permission Denied: Anonymous user cannot read %-v in Repo %-v\n"+
					"Anonymous user in Repo has Permissions: %-+v",
					unit.TypePullRequests,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			}
		}
		ctx.APIErrorNotFound()
		return
	}
}

func mustEnableIssuesOrPulls(ctx *context.APIContext) {
	if !ctx.Repo.Permission.CanRead(unit.TypeIssues) &&
		!(ctx.Repo.Repository.CanEnablePulls() && ctx.Repo.Permission.CanRead(unit.TypePullRequests)) {
		if ctx.Repo.Repository.CanEnablePulls() && log.IsTrace() {
			if ctx.IsSigned {
				log.Trace("Permission Denied: User %-v cannot read %-v and %-v in Repo %-v\n"+
					"User in Repo has Permissions: %-+v",
					ctx.Doer,
					unit.TypeIssues,
					unit.TypePullRequests,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			} else {
				log.Trace("Permission Denied: Anonymous user cannot read %-v and %-v in Repo %-v\n"+
					"Anonymous user in Repo has Permissions: %-+v",
					unit.TypeIssues,
					unit.TypePullRequests,
					ctx.Repo.Repository,
					ctx.Repo.Permission)
			}
		}
		ctx.APIErrorNotFound()
		return
	}
}

func mustEnableWiki(ctx *context.APIContext) {
	if !ctx.Repo.Permission.CanRead(unit.TypeWiki) {
		ctx.APIErrorNotFound()
		return
	}
}

// reqProjectsUnitAccess mirrors the web's reqUnitAccess for the Projects unit. Org
// visibility is too permissive for reads, org ownership too strict for writes.
func reqProjectsUnitAccess(accessMode perm.AccessMode) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		// "/users/{username}/projects" also accepts an organization, where checkTokenPublicOnly
		// does nothing because IsTokenAccessAllowed is false for orgs. Enforce it here, before
		// the admin bypass, so both spellings of the route answer alike.
		if ctx.PublicOnly && ctx.ContextUser.IsOrganization() && !ctx.ContextUser.Visibility.IsPublic() {
			ctx.APIError(http.StatusForbidden, "token scope is limited to public orgs")
			return
		}
		if ctx.IsUserSiteAdmin() {
			return
		}
		// individual visibility is handled by individualPermsChecker
		if ctx.ContextUser.IsOrganization() &&
			organization.OrgFromUser(ctx.ContextUser).AnyRepoUnitPermission(ctx, ctx.Doer, unit.TypeProjects) < accessMode {
			ctx.APIErrorNotFound()
		}
	}
}

// addProjectRoutes registers a scope's project tree, "writeChecks" guard every mutation.
func addProjectRoutes(m *web.Router, writeChecks ...any) {
	m.Get("", shared.ListProjects)
	m.Group("/{id}", func() {
		m.Get("", shared.GetProject)
		m.Get("/columns", shared.ListProjectColumns)
		m.Group("/columns/{column_id}", func() {
			m.Get("", shared.GetProjectColumn)
			m.Get("/issues", shared.ListProjectColumnIssues)
		})
	})
	m.Group("", func() {
		m.Post("", bind(api.CreateProjectOption{}), shared.CreateProject)
		m.Group("/{id}", func() {
			m.Patch("", bind(api.EditProjectOption{}), shared.EditProject)
			m.Delete("", shared.DeleteProject)
			m.Post("/columns", bind(api.CreateProjectColumnOption{}), shared.CreateProjectColumn)
			m.Post("/columns/move", bind(api.MoveProjectColumnsOption{}), shared.MoveProjectColumns)
			m.Group("/columns/{column_id}", func() {
				m.Patch("", bind(api.EditProjectColumnOption{}), shared.EditProjectColumn)
				m.Delete("", shared.DeleteProjectColumn)
				m.Post("/default", shared.SetDefaultProjectColumn)
				m.Post("/issues/{issue_id}", shared.AddIssueToProjectColumn)
				m.Delete("/issues/{issue_id}", shared.RemoveIssueFromProjectColumn)
			})
			m.Post("/issues/{issue_id}/move", bind(api.MoveProjectIssueOption{}), shared.MoveProjectIssue)
		})
	}, writeChecks...)
}

// mustEnableRepoProjects mirrors repo.MustEnableRepoProjects: the Projects unit can be
// readable while repo-level boards are disallowed, and the web UI then hides them entirely.
func mustEnableRepoProjects(ctx *context.APIContext) {
	projectsUnit := ctx.Repo.Repository.MustGetUnit(ctx, unit.TypeProjects)
	if !projectsUnit.ProjectsConfig().IsProjectsAllowed(repo_model.ProjectsModeRepo) {
		ctx.APIErrorNotFound()
	}
}

// FIXME: for consistency, maybe most mustNotBeArchived checks should be replaced with mustEnableEditor
func mustNotBeArchived(ctx *context.APIContext) {
	switch ctx.Req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return
	}
	if ctx.Repo.Repository.IsArchived {
		ctx.APIError(http.StatusLocked, "repo is archived")
		return
	}
	if ctx.Repo.Repository.IsBeingCreated() { // slithub: BR-MIG-01-007
		ctx.APIError(http.StatusLocked, "Repository is being created, you could retry after it finished") // slithub: BR-MIG-01-007
		return                                                                                            // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
}

func mustEnableEditor(ctx *context.APIContext) {
	if !ctx.Repo.Repository.CanContentChange() || ctx.Repo.Repository.IsBeingCreated() { // slithub: BR-MIG-01-007
		ctx.APIError(http.StatusLocked, "repo is not allowed to edit")
		return
	}
}

func mustEnableAttachments(ctx *context.APIContext) {
	if !setting.Attachment.Enabled {
		ctx.APIErrorNotFound()
		return
	}
}

// bind binding an obj to a func(ctx *context.APIContext)
func bind[T any](tmpl T) any {
	return func(ctx *context.APIContext) {
		form, errs := middleware.BindFormAny(ctx.Req, validation.Binder(), tmpl)
		if len(errs) > 0 {
			ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("%s: %s", errs[0].FieldNames, errs[0].Error()))
			return
		}
		web.SetForm(ctx, form)
	}
}

func buildAuthGroup() *auth.Group {
	group := auth.NewGroup(
		&auth.OAuth2{},
		&auth.HTTPSign{},
		&auth.Basic{}, // FIXME: this should be removed once we don't allow basic auth in API
	)
	if setting.Service.EnableReverseProxyAuthAPI {
		group.Add(&auth.ReverseProxy{}) // TODO: does it still make sense to support reverse proxy auth in API?
	}
	// others: API doesn't support SSPI auth because the caller should use token
	return group
}

func apiAuth(authMethod auth.Method) func(*context.APIContext) {
	return func(ctx *context.APIContext) {
		ar, err := common.AuthShared(ctx.Base, nil, authMethod)
		if err != nil {
			if slithub_ratelimit.RespondAPI(ctx, err) { // slithub: BR-ADMIN-09-001
				return // slithub: BR-ADMIN-09-001
			} // slithub: BR-ADMIN-09-001
			msg, ok := auth.ErrAsUserAuthMessage(err)
			msg = util.Iif(ok, msg, "invalid username, password or token")
			ctx.APIError(http.StatusUnauthorized, msg)
			return
		}
		ctx.Doer = ar.Doer
		ctx.IsSigned = ar.Doer != nil
		ctx.IsBasicAuth = ar.IsBasicAuth
	}
}

// verifyAuthWithOptionsAPI checks authentication according to options
func verifyAuthWithOptionsAPI(options *common.VerifyOptions) func(ctx *context.APIContext) {
	return func(ctx *context.APIContext) {
		// Check prohibit login users.
		if ctx.IsSigned {
			check := common.CheckSignedInUser(ctx.Doer, nil)
			if check.NeedActivateAccount {
				ctx.JSON(http.StatusForbidden, map[string]string{"message": "This account is not activated."})
				return
			} else if check.LoginIsProhibited {
				log.Info("Failed authentication attempt for %s from %s", ctx.Doer.Name, ctx.RemoteAddr())
				ctx.JSON(http.StatusForbidden, map[string]string{"message": "This account is prohibited from signing in, please contact your site administrator."})
				return
			} else if check.NeedChangePassword {
				msg := "You must change your password. Change it at: " + httplib.MakeAbsoluteURL(ctx, setting.AppSubURL+"/user/settings/change_password")
				ctx.JSON(http.StatusForbidden, map[string]string{"message": msg})
				return
			}
		}

		// Redirect to dashboard if user tries to visit any non-login page.
		if options.SignOutRequired && ctx.IsSigned && ctx.Req.URL.RequestURI() != "/" {
			ctx.Redirect(setting.AppSubURL + "/")
			return
		}

		if options.SignInRequired && slithub.RefuseAnonymousFeatures(ctx) { // slithub: BR-PLANS-01-001
			return // slithub: BR-PLANS-01-001
		} // slithub: BR-PLANS-01-001
		if options.SignInRequired && slithub.PublicScopeCatalogue(ctx) { // slithub: BR-API-04-028
			return // slithub: BR-API-04-028
		} // slithub: BR-API-04-028
		if options.SignInRequired && slithub.AppTokenRequest(ctx) { // slithub: BR-API-04-007
			return // slithub: BR-API-04-007
		} // slithub: BR-API-04-007
		if options.SignInRequired && !ctx.IsSigned {
			// Restrict API calls with error message.
			ctx.JSON(http.StatusForbidden, map[string]string{
				"message": "Only signed in user is allowed to call APIs.",
			})
			return
		}

		if options.AdminRequired {
			if !ctx.Doer.IsAdmin {
				ctx.JSON(http.StatusForbidden, map[string]string{
					"message": "You have no permission to request for this.",
				})
				return
			}
		}
	}
}

func individualPermsChecker(ctx *context.APIContext) {
	// org permissions have been checked in context.OrgAssignment(), but individual permissions haven't been checked.
	if ctx.ContextUser.IsIndividual() && !user_model.IsUserVisibleToViewer(ctx, ctx.ContextUser, ctx.Doer) {
		ctx.APIErrorNotFound()
	}
}

// check for and warn against deprecated authentication options
func checkDeprecatedAuthMethods(ctx *context.APIContext) {
	if ctx.FormString("token") != "" || ctx.FormString("access_token") != "" {
		ctx.Resp.Header().Set("X-Gitea-Warning", "token and access_token API authentication is deprecated and will be removed in gitea 1.23. Please use AuthorizationHeaderToken instead. Existing queries will continue to work but without authorization.")
	}
}

// Routes registers all v1 APIs routes to web application.
func Routes() *web.Router {
	m := web.NewRouter()

	// redirect HEAD requests to GET if no HEAD handler is defined (RFC 9110 §9.3.2)
	m.BeforeRouting(chi_middleware.GetHead)

	if setting.CORSConfig.Enabled {
		m.BeforeRouting(cors.Handler(cors.Options{
			AllowedOrigins:   setting.CORSConfig.AllowDomain,
			AllowedMethods:   setting.CORSConfig.Methods,
			AllowCredentials: setting.CORSConfig.AllowCredentials,
			AllowedHeaders:   append([]string{"Authorization", "X-Gitea-OTP"}, setting.CORSConfig.Headers...),
			MaxAge:           int(setting.CORSConfig.MaxAge.Seconds()),
		}))
	}

	m.AfterRouting(context.APIContexter())
	m.AfterRouting(common.AuditOrigin(audit_model.OriginAPI))
	m.AfterRouting(checkDeprecatedAuthMethods)

	// Get user from session if logged in.
	m.AfterRouting(apiAuth(buildAuthGroup()))
	m.AfterRouting(slithub.SessionRead)             // slithub: BR-API-04-024
	m.AfterRouting(slithub_ratelimit.APIMiddleware) // slithub: BR-ADMIN-09-001

	m.AfterRouting(verifyAuthWithOptionsAPI(&common.VerifyOptions{
		SignInRequired: setting.Service.RequireSignInViewStrict,
	}))

	addActionsRoutes := func(
		m *web.Router,
		reqReaderCheck func(ctx *context.APIContext),
		reqOwnerCheck func(ctx *context.APIContext),
		act actions.API,
	) {
		m.Group("/actions", func() {
			m.Group("/secrets", func() {
				m.Get("", reqToken(), reqOwnerCheck, act.ListActionsSecrets)
				m.Combo("/{secretname}").
					Put(reqToken(), reqOwnerCheck, bind(api.CreateOrUpdateSecretOption{}), act.CreateOrUpdateSecret).
					Delete(reqToken(), reqOwnerCheck, act.DeleteSecret)
			})

			m.Group("/variables", func() {
				m.Get("", reqToken(), reqOwnerCheck, act.ListVariables)
				m.Combo("/{variablename}").
					Get(reqToken(), reqOwnerCheck, act.GetVariable).
					Delete(reqToken(), reqOwnerCheck, act.DeleteVariable).
					Post(reqToken(), reqOwnerCheck, bind(api.CreateVariableOption{}), act.CreateVariable).
					Put(reqToken(), reqOwnerCheck, bind(api.UpdateVariableOption{}), act.UpdateVariable)
			})

			m.Group("/runners", func() {
				m.Get("", reqToken(), reqOwnerCheck, act.ListRunners)
				m.Post("/registration-token", reqToken(), reqOwnerCheck, act.CreateRegistrationToken)
				m.Get("/{runner_id}", reqToken(), reqOwnerCheck, act.GetRunner)
				m.Delete("/{runner_id}", reqToken(), reqOwnerCheck, act.DeleteRunner)
				m.Patch("/{runner_id}", reqToken(), reqOwnerCheck, bind(api.EditActionRunnerOption{}), act.UpdateRunner)
				m.Post("", reqToken(), reqOwnerCheck, rejectPublicOnly(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, bind(api.CreateSlithubRunnerOption{}), slithub.CreateRunner)                                                                                                                                           // slithub: BR-IAM-05-016
				m.Combo("/{runner_id}/token").Post(reqToken(), reqOwnerCheck, rejectPublicOnly(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RotateRunnerToken).Delete(reqToken(), reqOwnerCheck, rejectPublicOnly(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RevokeRunnerToken) // slithub: BR-IAM-05-016
			})
			m.Get("/runs", reqToken(), reqReaderCheck, act.ListWorkflowRuns)
			m.Get("/jobs", reqToken(), reqReaderCheck, act.ListWorkflowJobs)
		})
	}

	m.Group("", func() {
		// Miscellaneous (no scope required)
		if setting.API.EnableSwagger {
			m.Get("/swagger", func(ctx *context.APIContext) {
				ctx.Redirect(setting.AppSubURL + "/api/swagger")
			})
		}

		if setting.Federation.Enabled {
			m.Get("/nodeinfo", activitypub.NotImplemented)
			m.Any("/activitypub/*", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryActivityPub), activitypub.NotImplemented)
		}

		// Misc (public accessible)
		m.Group("", func() {
			m.Get("/version", misc.Version)
			m.Get("/rate_limit", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), slithub.GetRateLimit)              // slithub: BR-PLANS-06-005
			m.Get("/features", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), slithub.ListFeatures)                // slithub: BR-PLANS-01-001
			m.Get("/credential_types", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), slithub.ListCredentialTypes) // slithub: BR-IAM-05-001
			m.Get("/signing-key.gpg", misc.SigningKeyGPG)
			m.Get("/signing-key.pub", misc.SigningKeySSH)
			m.Post("/markup", reqToken(), bind(api.MarkupOption{}), misc.Markup)
			m.Post("/markdown", reqToken(), bind(api.MarkdownOption{}), misc.Markdown)
			m.Post("/markdown/raw", reqToken(), misc.MarkdownRaw)
			m.Get("/gitignore/templates", misc.ListGitignoresTemplates)
			m.Get("/gitignore/templates/{name}", misc.GetGitignoreTemplateInfo)
			m.Get("/licenses", misc.ListLicenseTemplates)
			m.Get("/licenses/{name}", misc.GetLicenseTemplateInfo)
			m.Get("/label/templates", misc.ListLabelTemplates)
			m.Get("/label/templates/{name}", misc.GetLabelTemplate)
			m.Get("/audit/schema", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), slithub.GetAuditSchema)                                                                                       // slithub: BR-GOV-02-007
			m.Get("/audit/types", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), slithub.ListAuditTypes)                                                                                        // slithub: BR-GOV-02-006
			m.Get("/audit/events", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryAdmin), rejectPublicOnly(), slithub.RequireAdminTwoFactor, slithub.RequireAuditLogReader, slithub.ListInstanceAuditEvents) // slithub: BR-PLANS-01-013

			m.Group("/settings", func() {
				m.Get("/ui", settings.GetGeneralUISettings)
				m.Get("/api", settings.GetGeneralAPISettings)
				m.Get("/attachment", settings.GetGeneralAttachmentSettings)
				m.Get("/repository", settings.GetGeneralRepoSettings)
				m.Get("/oauth_scopes", slithub.GetOAuthScopes) // slithub: BR-API-04-028
			})
		})

		// Token introspection and deletion endpoint
		m.Combo("/token").
			Get(reqToken(), token.GetCurrentToken).
			Delete(reqToken(), token.DeleteCurrentToken)

		// Notifications (requires 'notifications' scope)
		// The notifications API is not available for public-only tokens because a user's notifications mix
		// public and private repository events in the same mailbox.
		m.Group("/notifications", func() {
			m.Combo("").
				Get(reqToken(), notify.ListNotifications).
				Put(reqToken(), notify.ReadNotifications)
			m.Get("/new", reqToken(), notify.NewAvailable)
			m.Combo("/threads/{id}").
				Get(reqToken(), notify.GetThread).
				Patch(reqToken(), notify.ReadThread)
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryNotification), rejectPublicOnly())

		// Users (requires user scope)
		m.Group("/users", func() {
			m.Get("/search", reqExploreSignIn(), reqUsersExploreEnabled(), user.Search)

			m.Group("/{username}", func() {
				m.Get("", reqExploreSignIn(), user.GetInfo)

				if setting.Service.EnableUserHeatmap {
					m.Get("/heatmap", user.GetUserHeatmapData)
				}

				m.Get("/repos", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), reqExploreSignIn(), user.ListUserRepos)
				m.Get("/projects", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryIssue), reqExploreSignIn(),
					reqProjectsUnitAccess(perm.AccessModeRead), shared.ListProjects)
				m.Group("/tokens", func() {
					m.Combo("").Get(user.ListAccessTokens).
						Post(bind(api.CreateAccessTokenOption{}), reqToken(), user.CreateAccessToken)
					m.Combo("/{id}").Delete(reqToken(), user.DeleteAccessToken)
					m.Post("/{id}/rotate", reqToken(), slithub.RotateAccessToken)                                                                                                             // slithub: BR-IAM-05-005
					m.Combo("/{id}/restriction", reqToken(), rejectPublicOnly()).Get(slithub.GetTokenRestriction).Put(bind(api.SlithubTokenRestrictionOption{}), slithub.SetTokenRestriction) // slithub: BR-IAM-05-003
				}, reqSelfOrAdmin(), reqBasicOrRevProxyAuth(), slithub.RequireAdminTwoFactorForOthers, slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword) // slithub: BR-IAM-05-005, BR-IAM-05-003

				m.Get("/activities/feeds", user.ListUserActivityFeeds)
			}, context.UserAssignmentAPI(), checkTokenPublicOnly(), individualPermsChecker)
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser))

		// Users (requires user scope)
		m.Group("/users", func() {
			m.Group("/{username}", func() {
				m.Get("/keys", user.ListPublicKeys)
				m.Get("/gpg_keys", user.ListGPGKeys)

				m.Get("/followers", user.ListFollowers)
				m.Group("/following", func() {
					m.Get("", user.ListFollowing)
					m.Get("/{target}", user.CheckFollowing)
				})

				m.Get("/starred", reqStarsEnabled(), user.GetStarredRepos)

				m.Get("/subscriptions", user.GetWatchedRepos)
			}, context.UserAssignmentAPI(), checkTokenPublicOnly(), individualPermsChecker)
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), reqToken())

		// Users (requires user scope)
		contextRealDoerUser := authenticatedUserAsContextUser(false)
		contextRealOrSystemUser := authenticatedUserAsContextUser(true)
		m.Get("/user", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), reqToken(), contextRealOrSystemUser, checkTokenPublicOnly(), user.GetAuthenticatedUser)
		m.Group("/user", func() {
			m.Get("/orgs", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), org.ListMyOrgs)
			m.Get("/sessions", rejectPublicOnly(), slithub.ListMySessions)                                                                                                                                                                      // slithub: BR-IAM-01-028
			m.Delete("/sessions/{id}", rejectPublicOnly(), slithub.RevokeMySession)                                                                                                                                                             // slithub: BR-IAM-01-028
			m.Combo("/admin_mode", rejectPublicOnly()).Get(slithub.GetMyAdminMode).Put(bind(api.SlithubAdminModeOption{}), slithub.SetMyAdminMode)                                                                                              // slithub: BR-IAM-06-018
			m.Combo("/default_branch", rejectPublicOnly()).Get(slithub.GetMyDefaultBranch).Put(bind(api.SlithubDefaultBranchOption{}), slithub.SetMyDefaultBranch)                                                                              // slithub: BR-REPO-03-011
			m.Get("/delegation_consents", rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.ListMyDelegationConsents)                                                                                                             // slithub: BR-GOV-02-008
			m.Combo("/delegation_consents/{org}", rejectPublicOnly(), slithub.RefuseRestrictedCredential).Put(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, slithub.GiveDelegationConsent).Delete(slithub.WithdrawDelegationConsent) // slithub: BR-GOV-02-008
			m.Group("/settings", func() {
				m.Get("", user.GetUserSettings)
				m.Patch("", bind(api.UserSettingsOptions{}), user.UpdateUserSettings)
			}, rejectPublicOnly())
			m.Group("/projects", func() {
				addProjectRoutes(m, reqToken())
			}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryIssue))
			// Email addresses are always private account data.
			m.Combo("/emails", rejectPublicOnly()).
				Get(user.ListEmails).
				Post(bind(api.CreateEmailOption{}), user.AddEmail).
				Delete(bind(api.DeleteEmailOption{}), user.DeleteEmail)

			// manage user-level actions features
			m.Group("/actions", func() {
				m.Group("/secrets", func() {
					m.Combo("/{secretname}").
						Put(bind(api.CreateOrUpdateSecretOption{}), user.CreateOrUpdateSecret).
						Delete(user.DeleteSecret)
				})

				m.Group("/variables", func() {
					m.Get("", user.ListVariables)
					m.Combo("/{variablename}").
						Get(user.GetVariable).
						Delete(user.DeleteVariable).
						Post(bind(api.CreateVariableOption{}), user.CreateVariable).
						Put(bind(api.UpdateVariableOption{}), user.UpdateVariable)
				})

				m.Group("/runners", func() {
					m.Get("", reqToken(), user.ListRunners)
					m.Post("/registration-token", reqToken(), user.CreateRegistrationToken)
					m.Get("/{runner_id}", reqToken(), user.GetRunner)
					m.Delete("/{runner_id}", reqToken(), user.DeleteRunner)
					m.Patch("/{runner_id}", reqToken(), bind(api.EditActionRunnerOption{}), user.UpdateRunner)
					m.Post("", reqToken(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, bind(api.CreateSlithubRunnerOption{}), slithub.CreateRunner)                                                                                                        // slithub: BR-IAM-05-016
					m.Combo("/{runner_id}/token").Post(reqToken(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RotateRunnerToken).Delete(reqToken(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RevokeRunnerToken) // slithub: BR-IAM-05-016
				})

				m.Get("/runs", reqToken(), user.ListWorkflowRuns)
				m.Get("/jobs", reqToken(), user.ListWorkflowJobs)
			}, rejectPublicOnly())

			m.Get("/followers", user.ListMyFollowers)
			m.Group("/following", func() {
				m.Get("", user.ListMyFollowing)
				m.Group("/{username}", func() {
					m.Get("", user.CheckMyFollowing)
					m.Put("", user.Follow)
					m.Delete("", user.Unfollow)
				}, context.UserAssignmentAPI())
			})

			// (admin:public_key scope)
			m.Group("/keys", func() {
				m.Combo("").Get(user.ListMyPublicKeys).
					Post(bind(api.CreateKeyOption{}), user.CreatePublicKey)
				m.Combo("/{id}").Get(user.GetPublicKey).
					Delete(user.DeletePublicKey)
			}, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword) // slithub: BR-IAM-05-003

			// (admin:application scope)
			m.Group("/applications", func() {
				m.Combo("/oauth2").
					Get(user.ListOauth2Applications).
					Post(bind(api.CreateOAuth2ApplicationOptions{}), user.CreateOauth2Application)
				m.Combo("/oauth2/{id}").
					Delete(user.DeleteOauth2Application).
					Patch(bind(api.CreateOAuth2ApplicationOptions{}), user.UpdateOauth2Application).
					Get(user.GetOauth2Application)
				m.Combo("/oauth2/{id}/scopes").Get(slithub.GetOAuthAppScopes).Put(bind(api.SlithubOAuthScopes{}), slithub.SetOAuthAppScopes) // slithub: BR-API-04-009
			}, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword) // slithub: BR-IAM-05-003

			// (admin:gpg_key scope)
			m.Group("/gpg_keys", func() {
				m.Combo("").Get(user.ListMyGPGKeys).
					Post(bind(api.CreateGPGKeyOption{}), user.CreateGPGKey)
				m.Combo("/{id}").Get(user.GetGPGKey).
					Delete(user.DeleteGPGKey)
			}, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword) // slithub: BR-IAM-05-003
			m.Get("/gpg_key_token", rejectPublicOnly(), user.GetVerificationToken)
			m.Post("/gpg_key_verify", rejectPublicOnly(), bind(api.VerifyGPGKeyOption{}), user.VerifyUserGPGKey)

			// (repo scope)
			m.Combo("/repos", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository)).Get(user.ListMyRepos).
				Post(rejectPublicOnly(), bind(api.CreateRepoOption{}), repo.Create)

			// (repo scope)
			m.Group("/starred", func() {
				m.Get("", user.GetMyStarredRepos)
				m.Group("/{username}/{reponame}", func() {
					m.Get("", user.IsStarring)
					m.Put("", user.Star)
					m.Delete("", user.Unstar)
				}, repoAssignment(), checkTokenPublicOnly())
			}, reqStarsEnabled(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository))
			m.Get("/times", rejectPublicOnly(), repo.ListMyTrackedTimes)
			m.Get("/stopwatches", rejectPublicOnly(), repo.GetStopwatches)
			m.Get("/subscriptions", user.GetMyWatchedRepos)
			m.Get("/teams", rejectPublicOnly(), org.ListUserTeams)
			m.Group("/hooks", func() {
				m.Combo("").Get(user.ListHooks).
					Post(bind(api.CreateHookOption{}), user.CreateHook)
				m.Combo("/{id}").Get(user.GetHook).
					Patch(bind(api.EditHookOption{}), user.EditHook).
					Delete(user.DeleteHook)
			}, reqWebhooksEnabled(), rejectPublicOnly())

			m.Group("/avatar", func() {
				m.Post("", bind(api.UpdateUserAvatarOption{}), user.UpdateAvatar)
				m.Delete("", user.DeleteAvatar)
			}, rejectPublicOnly())

			m.Group("/blocks", func() {
				m.Get("", user.ListBlocks)
				m.Group("/{username}", func() {
					m.Get("", user.CheckUserBlock)
					m.Put("", user.BlockUser)
					m.Delete("", user.UnblockUser)
				}, context.UserAssignmentAPI(), checkTokenPublicOnly())
			}, rejectPublicOnly())
			m.Combo("/apps").Get(slithub.ListMyApps).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubAppOption{}), slithub.CreateMyApp)                            // slithub: BR-API-04-001
			m.Combo("/installations").Get(slithub.ListMyInstallations).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubInstallationOption{}), slithub.InstallOnMe) // slithub: BR-API-04-005
			m.Delete("/installations/{id}", rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.UninstallMine)                                                                                                                                     // slithub: BR-API-04-005
			m.Post("/installations/{id}/permissions/approve", reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.ApproveMyPermissions)                                                   // slithub: BR-API-04-005
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), reqToken(), contextRealDoerUser, checkTokenPublicOnly())

		m.Group("/apps/{id}", func() { // slithub: BR-API-04-001
			m.Combo("").Get(slithub.GetApp).Patch(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.EditSlithubAppOption{}), slithub.EditApp).Delete(rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.DeleteApp) // slithub: BR-API-04-001
			m.Get("/installations", slithub.ListAppInstallations)                                                                                                                                                                                                                                       // slithub: BR-API-04-005
			m.Get("/deliveries", slithub.ListAppDeliveries)                                                                                                                                                                                                                                             // slithub: BR-API-04-001
			m.Combo("/keys").Get(slithub.ListAppKeys).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.AddAppKey)                                                                                                          // slithub: BR-API-04-007
			m.Delete("/keys/{key_id}", rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.DeleteAppKey)                                                                                                                                                                                    // slithub: BR-API-04-007
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), reqToken(), contextRealDoerUser, checkTokenPublicOnly()) // slithub: BR-API-04-001
		m.Post("/app/installations/{id}/access_tokens", slithub.LimitAppMint, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubAppTokenOption{}), slithub.MintAppToken) // slithub: BR-API-04-007
		// Repositories (requires repo scope, org scope)
		m.Post("/org/{org}/repos",
			// FIXME: we need org in context
			tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization, auth_model.AccessTokenScopeCategoryRepository),
			reqToken(),
			rejectPublicOnly(),
			bind(api.CreateRepoOption{}),
			repo.CreateOrgRepoDeprecated)

		// requires repo scope
		// FIXME: Don't expose repository id outside of the system
		m.Combo("/repositories/{id}", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository)).Get(repo.GetByID)
		m.Post("/repo_deletions/{id}/restore", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), rejectPublicOnly(), slithub.RestoreRepo)                                                                            // slithub: BR-ORG-03-005
		m.Get("/user/repo_deletions", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser), rejectPublicOnly(), slithub.ListMyRepoDeletions)                                                                                   // slithub: BR-ORG-03-005
		m.Get("/orgs/{org}/repo_deletions", reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), orgAssignment(true), checkTokenPublicOnly(), rejectPublicOnly(), slithub.GroupVisible, slithub.ListOrgRepoDeletions) // slithub: BR-ORG-03-005

		// Repos (requires repo scope)
		m.Group("/repos", func() {
			m.Get("/search", slithub.RequireExploreSignIn, repo.Search) // slithub: BR-SEARCH-05-003

			// (repo scope)
			m.Post("/migrate", reqToken(), rejectPublicOnly(), bind(api.MigrateRepoOptions{}), repo.Migrate)

			m.Group("/{username}/{reponame}", func() {
				m.Get("/compare/*", reqRepoReader(unit.TypeCode), repo.CompareDiff)
				m.Get("/contributors", reqRepoReader(unit.TypeCode), slithub.ListContributors)                           // slithub: BR-REPO-02-051
				m.Get("/changelog", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(true), slithub.GetChangelog) // slithub: BR-REPO-02-051

				m.Get("/audit/events", reqToken(), reqAnyRepoReader(), slithub.ListRepoAuditEvents)                                                                                                                                                                          // slithub: BR-GOV-02-001
				m.Get("/limits", slithub.ListRepoLimits)                                                                                                                                                                                                                     // slithub: BR-PLANS-06-031
				m.Combo("/approval_rules", reqToken(), reqAdmin(), rejectPublicOnly()).Get(slithub.ListApprovalRules).Post(bind(api.SlithubCreateApprovalRuleOption{}), mustNotBeArchived, slithub.CreateApprovalRule)                                                       // slithub: BR-CR-04-008
				m.Combo("/approval_rules/{id}", reqToken(), reqAdmin(), rejectPublicOnly()).Get(slithub.GetApprovalRule).Patch(bind(api.SlithubEditApprovalRuleOption{}), mustNotBeArchived, slithub.EditApprovalRule).Delete(mustNotBeArchived, slithub.DeleteApprovalRule) // slithub: BR-CR-04-008
				m.Combo("/invitations", reqToken(), reqAdmin(), rejectPublicOnly()).Get(slithub.ListRepoInvitations).Post(bind(api.SlithubCreateInvitationOption{}), slithub.CreateRepoInvitation)                                                                           // slithub: BR-ORG-02-005
				m.Delete("/invitations/{id}", reqToken(), reqAdmin(), rejectPublicOnly(), slithub.DeleteRepoInvitation)                                                                                                                                                      // slithub: BR-ORG-02-005
				m.Combo("/shares", reqToken(), reqAdmin(), rejectPublicOnly()).Get(slithub.ListRepoShares).Post(bind(api.SlithubCreateShareOption{}), slithub.CreateRepoShare)                                                                                               // slithub: BR-ORG-02-027
				m.Delete("/shares/{group_id}", reqToken(), reqAdmin(), rejectPublicOnly(), slithub.DeleteRepoShare)                                                                                                                                                          // slithub: BR-ORG-02-027
				m.Combo("/limits/{key}", reqToken()).Put(slithub.SetRepoLimit).Delete(slithub.UnsetRepoLimit)                                                                                                                                                                // slithub: BR-PLANS-06-031
				m.Combo("/merge_queue/branches").Get(reqRepoReader(unit.TypePullRequests), slithub.ListMergeQueueBranches).Post(reqToken(), mustNotBeArchived, bind(api.SlithubMergeQueueBranchOption{}), slithub.EnableMergeQueue)                                          // slithub: BR-CR-05-017
				m.Delete("/merge_queue/branches/{id}", reqToken(), mustNotBeArchived, slithub.DisableMergeQueue)                                                                                                                                                             // slithub: BR-CR-05-017
				m.Get("/merge_queue/entries", reqRepoReader(unit.TypePullRequests), slithub.ListMergeQueueEntries)                                                                                                                                                           // slithub: BR-CR-05-019
				m.Combo("/push_rules").Get(slithub.GetPushRules).Delete(reqToken(), slithub.DeletePushRules)                                                                                                                                                                 // slithub: BR-REPO-06-001
				m.Get("/import", reqAnyRepoReader(), slithub.GetRepoImport)                                                                                                                                                                                                  // slithub: BR-MIG-01-013
				m.Get("/rulesets/rule-suites", reqRepoReader(unit.TypeCode), slithub.ListRuleSuites)                                                                                                                                                                         // slithub: BR-REPO-05-030

				m.Combo("/access_tokens", reqToken(), reqAdmin(), rejectPublicOnly()).Get(slithub.ListRepoResourceTokens).Post(reqBasicOrRevProxyAuth(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, bind(api.SlithubCreateResourceTokenOption{}), slithub.CreateRepoResourceToken) // slithub: BR-IAM-05-013
				m.Combo("").Get(reqAnyRepoReader(), repo.Get).
					Delete(reqToken(), reqRepoDangerZone(), repo.Delete).
					Patch(reqToken(), reqAdmin(), bind(api.EditRepoOption{}), repo.Edit)
				m.Combo("/visibility").Get(reqAnyRepoReader(), slithub.GetRepoVisibility).Put(reqToken(), reqAdmin(), bind(api.SlithubRepoVisibilityOption{}), slithub.SetRepoVisibility) // slithub: BR-REPO-01-029
				m.Post("/restore", reqToken(), rejectPublicOnly(), slithub.RestoreRepoByName)                                                                                             // slithub: BR-REPO-01-028
				m.Post("/housekeeping", reqToken(), rejectPublicOnly(), reqAdmin(), slithub.RepoHousekeeping)                                                                             // slithub: BR-REPO-01-041
				m.Post("/generate", reqToken(), rejectPublicOnly(), reqRepoReader(unit.TypeCode), bind(api.GenerateRepoOption{}), repo.Generate)
				m.Group("/transfer", func() {
					m.Post("", reqRepoDangerZone(), bind(api.TransferRepoOption{}), repo.Transfer)
					m.Post("/accept", repo.AcceptTransfer)
					m.Post("/reject", repo.RejectTransfer)
				}, reqToken())

				// Adds the routes for secrets/variables and runner management
				addActionsRoutes(m, reqRepoReader(unit.TypeActions), reqOwner(), repo.NewAction())

				m.Group("/actions/workflows", func() {
					m.Get("", repo.ActionsListRepositoryWorkflows)
					m.Get("/{workflow_id}", repo.ActionsGetWorkflow)
					m.Get("/{workflow_id}/runs", repo.ActionsListWorkflowRuns)
					m.Put("/{workflow_id}/disable", reqRepoWriter(unit.TypeActions), repo.ActionsDisableWorkflow)
					m.Put("/{workflow_id}/enable", reqRepoWriter(unit.TypeActions), repo.ActionsEnableWorkflow)
					m.Post("/{workflow_id}/dispatches", reqRepoWriter(unit.TypeActions), bind(api.CreateActionWorkflowDispatch{}), repo.ActionsDispatchWorkflow)
				}, context.ReferencesGitRepo(), reqToken(), reqRepoReader(unit.TypeActions))

				m.Group("/actions/jobs", func() {
					m.Get("/{job_id}", repo.GetWorkflowJob)
					m.Get("/{job_id}/logs", repo.DownloadActionsRunJobLogs)
					m.Get("/{job_id}/stop_reason", slithub.JobStopReason) // slithub: BR-PLANS-06-010
				}, reqToken(), reqRepoReader(unit.TypeActions))

				m.Group("/hooks/git", func() {
					m.Combo("").Get(repo.ListGitHooks)
					m.Group("/{id}", func() {
						m.Combo("").Get(repo.GetGitHook).
							Patch(bind(api.EditGitHookOption{}), repo.EditGitHook).
							Delete(repo.DeleteGitHook)
					})
				}, reqToken(), reqAdmin(), reqGitHook(), context.ReferencesGitRepo(true))
				m.Group("/hooks", func() {
					m.Combo("").Get(repo.ListHooks).
						Post(bind(api.CreateHookOption{}), repo.CreateHook)
					m.Group("/{id}", func() {
						m.Combo("").Get(repo.GetHook).
							Patch(bind(api.EditHookOption{}), repo.EditHook).
							Delete(repo.DeleteHook)
						m.Post("/tests", context.ReferencesGitRepo(), context.RepoRefForAPI, repo.TestHook)
					})
				}, reqToken(), reqAdmin(), reqWebhooksEnabled())
				m.Group("/collaborators", func() {
					m.Get("", reqAnyRepoReader(), repo.ListCollaborators)
					m.Group("/{collaborator}", func() {
						m.Combo("").Get(reqAnyRepoReader(), repo.IsCollaborator).
							Put(reqAdmin(), bind(api.AddCollaboratorOption{}), slithub.CollaboratorRole, repo.AddOrUpdateCollaborator). // slithub: BR-IAM-04-001
							Delete(reqAdmin(), slithub.CollaboratorRoleClear, repo.DeleteCollaborator)                                  // slithub: BR-IAM-04-001
						m.Get("/permission", repo.GetRepoPermissions)
					})
				}, reqToken())
				m.Get("/access_list", reqToken(), reqAnyRepoReader(), slithub.ListAccess)                                                                                                         // slithub: BR-IAM-04-008
				m.Combo("/security_alerts", reqToken()).Get(slithub.ListSecretAlerts).Post(rejectPublicOnly(), bind(api.SlithubCreateSecretAlertOption{}), slithub.CreateSecretAlert)             // slithub: BR-IAM-04-003
				m.Combo("/security_alerts/{id}", reqToken()).Get(slithub.GetSecretAlert).Patch(rejectPublicOnly(), bind(api.SlithubEditSecretAlertOption{}), slithub.EditSecretAlert)             // slithub: BR-IAM-04-003
				m.Combo("/security_settings", reqToken()).Get(slithub.GetSecuritySettings).Patch(rejectPublicOnly(), bind(api.SlithubEditSecuritySettingsOption{}), slithub.EditSecuritySettings) // slithub: BR-IAM-04-009
				m.Group("/roles", func() {                                                                                                                                                        // slithub: BR-IAM-04-013
					m.Combo("").Get(reqAnyRepoReader(), slithub.ListRepoRoles).Post(rejectPublicOnly(), bind(api.SlithubCreateRoleOption{}), slithub.CreateRepoRole)         // slithub: BR-IAM-04-013
					m.Combo("/{role}").Patch(rejectPublicOnly(), bind(api.SlithubEditRoleOption{}), slithub.EditRepoRole).Delete(rejectPublicOnly(), slithub.DeleteRepoRole) // slithub: BR-IAM-04-013
					m.Combo("/{role}/users/{assignee}").Put(rejectPublicOnly(), slithub.AssignRepoRoleUser).Delete(rejectPublicOnly(), slithub.UnassignRepoRoleUser)         // slithub: BR-IAM-04-001
					m.Combo("/{role}/teams/{teamid}").Put(rejectPublicOnly(), slithub.AssignRepoRoleTeam).Delete(rejectPublicOnly(), slithub.UnassignRepoRoleTeam)           // slithub: BR-IAM-04-001
					m.Get("/{role}", reqAnyRepoReader(), slithub.GetRepoRole)                                                                                                // slithub: BR-IAM-04-016
					m.Get("/{role}/assignments", slithub.ListRepoRoleAssignments)                                                                                            // slithub: BR-IAM-04-016
					m.Combo("/{role}/groups/{group_id}").Put(rejectPublicOnly(), slithub.AssignRepoRoleGroup).Delete(rejectPublicOnly(), slithub.UnassignRepoRoleGroup)      // slithub: BR-IAM-04-016
					m.Put("/{role}/directory_groups", rejectPublicOnly(), bind(api.SlithubDirectoryGroupOption{}), slithub.AssignRepoRoleDirGroup)                           // slithub: BR-IAM-04-016
					m.Delete("/{role}/directory_groups/{dirgroup_id}", rejectPublicOnly(), slithub.UnassignRepoRoleDirGroup)                                                 // slithub: BR-IAM-04-016
				}, reqToken()) // slithub: BR-IAM-04-013
				m.Get("/former_collaborators", reqToken(), slithub.ListFormerCollaborators)                                             // slithub: BR-IAM-04-024
				m.Post("/former_collaborators/{collaborator}/reinstate", reqToken(), rejectPublicOnly(), slithub.ReinstateCollaborator) // slithub: BR-IAM-04-024
				m.Get("/assignees", reqToken(), reqAnyRepoReader(), repo.GetAssignees)
				m.Get("/assignees/{assignee}", reqToken(), reqAnyRepoReader(), repo.CheckRepoIssueAssignee)
				m.Get("/reviewers", reqToken(), reqAnyRepoReader(), repo.GetReviewers)
				m.Group("/teams", func() {
					m.Get("", reqAnyRepoReader(), repo.ListTeams)
					m.Combo("/{team}").Get(reqAnyRepoReader(), repo.IsTeam).
						Put(reqAdmin(), repo.AddTeam).
						Delete(reqAdmin(), repo.DeleteTeam)
				}, reqToken())
				m.Get("/raw/*", context.ReferencesGitRepo(), context.RepoRefForAPI, reqRepoReader(unit.TypeCode), repo.GetRawFile)
				m.Get("/blame/*", context.ReferencesGitRepo(), context.RepoRefForAPI, reqRepoReader(unit.TypeCode), slithub.GetBlame) // slithub: BR-REPO-02-052
				m.Get("/media/*", context.ReferencesGitRepo(), context.RepoRefForAPI, reqRepoReader(unit.TypeCode), repo.GetRawFileOrLFS)
				m.Methods("HEAD,GET", "/archive/*", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(true), repo.GetArchive)
				m.Combo("/forks").Get(repo.ListForks).
					Post(reqToken(), reqRepoReader(unit.TypeCode), bind(api.CreateForkOption{}), repo.CreateFork)
				m.Post("/merge-upstream", reqToken(), mustNotBeArchived, reqRepoWriter(unit.TypeCode), bind(api.MergeUpstreamRequest{}), repo.MergeUpstream)
				m.Group("/branches", func() {
					m.Get("", repo.ListBranches)
					m.Get("/*", repo.GetBranch)
					m.Delete("/*", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, repo.DeleteBranch)
					m.Post("", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, bind(api.CreateBranchRepoOption{}), repo.CreateBranch)
					m.Post("/delete_merged", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, slithub.DeleteMergedBranches) // slithub: BR-REPO-03-040
					m.Put("/*", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, bind(api.UpdateBranchRepoOption{}), repo.UpdateBranch)
					m.Patch("/*", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, bind(api.RenameBranchRepoOption{}), repo.RenameBranch)
				}, context.ReferencesGitRepo(), reqRepoReader(unit.TypeCode))
				m.Group("/branch_protections", func() {
					m.Get("", repo.ListBranchProtections)
					m.Post("", bind(api.CreateBranchProtectionOption{}), mustNotBeArchived, repo.CreateBranchProtection)
					m.Group("/*", func() {
						m.Get("", repo.GetBranchProtection)
						m.Patch("", bind(api.EditBranchProtectionOption{}), mustNotBeArchived, repo.EditBranchProtection)
						m.Delete("", mustNotBeArchived, repo.DeleteBranchProtection)
					})
					m.Post("/priority", bind(api.UpdateBranchProtectionPriories{}), mustNotBeArchived, repo.UpdateBranchProtectionPriories)
				}, reqToken(), reqAdmin())
				m.Group("/tags", func() {
					m.Get("", repo.ListTags)
					m.Get("/*", repo.GetTag)
					m.Post("", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, bind(api.CreateTagOption{}), repo.CreateTag)
					m.Delete("/*", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, repo.DeleteTag)
				}, reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(true))
				m.Group("/tag_protections", func() {
					m.Combo("").Get(repo.ListTagProtection).
						Post(bind(api.CreateTagProtectionOption{}), mustNotBeArchived, repo.CreateTagProtection)
					m.Group("/{id}", func() {
						m.Combo("").Get(repo.GetTagProtection).
							Patch(bind(api.EditTagProtectionOption{}), mustNotBeArchived, repo.EditTagProtection).
							Delete(repo.DeleteTagProtection)
					})
				}, reqToken(), reqAdmin())
				m.Group("/environments", func() { // slithub: BR-PLANS-01-011
					m.Get("", slithub.ListEnvironments)                                                                                                                                                                // slithub: BR-PLANS-01-011
					m.Combo("/{environment_name}").Get(slithub.GetEnvironment).Put(reqToken(), bind(api.SlithubEnvironmentOption{}), slithub.PutEnvironment).Delete(reqToken(), slithub.DeleteEnvironment)             // slithub: BR-PLANS-01-011
					m.Combo("/{environment_name}/deployment-branch-policies").Get(slithub.ListBranchPolicies).Post(reqToken(), bind(api.SlithubBranchPolicyOption{}), slithub.AddBranchPolicy)                         // slithub: BR-PLANS-01-011
					m.Combo("/{environment_name}/deployment-branch-policies/{branch_policy_id}").Get(slithub.GetBranchPolicy).Delete(reqToken(), slithub.DeleteBranchPolicy)                                           // slithub: BR-PLANS-01-011
					m.Get("/{environment_name}/secrets", reqToken(), slithub.ListEnvironmentSecrets)                                                                                                                   // slithub: BR-PLANS-01-011
					m.Combo("/{environment_name}/secrets/{secret_name}").Put(reqToken(), bind(api.SlithubEnvironmentSecretOption{}), slithub.SetEnvironmentSecret).Delete(reqToken(), slithub.DeleteEnvironmentSecret) // slithub: BR-PLANS-01-011
				}, reqRepoReader(unit.TypeActions)) // slithub: BR-PLANS-01-011
				m.Group("/actions", func() {
					m.Get("/tasks", repo.ListActionTasks)
					m.Group("/runs", func() {
						m.Group("/{run}", func() {
							m.Get("", repo.GetWorkflowRun)
							m.Group("/attempts/{attempt}", func() {
								m.Get("", repo.GetWorkflowRunAttempt)
								m.Get("/jobs", repo.ListWorkflowRunAttemptJobs)
							})
							m.Delete("", reqToken(), reqRepoWriter(unit.TypeActions), repo.DeleteActionRun)
							m.Post("/rerun", reqToken(), reqRepoWriter(unit.TypeActions), repo.RerunWorkflowRun)
							m.Post("/rerun-failed-jobs", reqToken(), reqRepoWriter(unit.TypeActions), repo.RerunFailedWorkflowRun)
							m.Post("/cancel", reqToken(), reqRepoWriter(unit.TypeActions), repo.CancelWorkflowRun)
							m.Post("/force-cancel", reqToken(), reqRepoWriter(unit.TypeActions), repo.ForceCancelWorkflowRun)
							m.Post("/approve", reqToken(), reqRepoWriter(unit.TypeActions), repo.ApproveWorkflowRun)
							m.Group("/jobs", func() {
								m.Get("", repo.ListWorkflowRunJobs)
								m.Post("/{job_id}/rerun", reqToken(), reqRepoWriter(unit.TypeActions), repo.RerunWorkflowJob)
							})
							m.Combo("/pending_deployments").Get(slithub.ListPendingDeployments).Post(reqToken(), bind(api.SlithubReviewDeploymentsOption{}), slithub.ReviewPendingDeployments) // slithub: BR-PLANS-01-011
							m.Get("/logs", reqToken(), repo.GetWorkflowRunLogs)
							m.Get("/artifacts", repo.GetArtifactsOfRun)
						})
					})
					m.Get("/artifacts", repo.GetArtifacts)
					m.Group("/artifacts/{artifact_id}", func() {
						m.Get("", repo.GetArtifact)
						m.Delete("", reqRepoWriter(unit.TypeActions), repo.DeleteArtifact)
					})
					m.Get("/artifacts/{artifact_id}/zip", repo.DownloadArtifact)
				}, reqRepoReader(unit.TypeActions))
				m.Post("/keys/tokens", reqToken(), slithub.ReqDeployTokenManager, bind(api.CreateDeployKeyTokenOption{}), repo.CreateDeployToken)                                                                                                                                             // slithub: BR-IAM-04-013 (moved out of the /keys group, contract S29)
				m.Combo("/deploy_tokens", reqToken(), slithub.ReqDeployTokenManager, rejectPublicOnly()).Get(slithub.ListRepoDeployTokens).Post(slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, bind(api.SlithubCreateDeployTokenOption{}), slithub.CreateRepoDeployToken) // slithub: BR-IAM-05-020
				m.Delete("/deploy_tokens/{id}", reqToken(), slithub.ReqDeployTokenManager, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, slithub.DeleteRepoDeployToken)                                                                              // slithub: BR-IAM-05-020
				m.Group("/keys", func() {
					m.Combo("").Get(repo.ListDeployKeys).
						Post(bind(api.CreateKeyOption{}), repo.CreateDeployKey)
					m.Combo("/{id}").Get(repo.GetDeployKey).
						Delete(repo.DeleteDeployKey)
				}, reqToken(), reqAdmin())
				m.Group("/times", func() {
					m.Combo("").Get(repo.ListTrackedTimesByRepository)
					m.Combo("/{timetrackingusername}").Get(repo.ListTrackedTimesByUser)
				}, mustEnableIssues, reqToken())
				m.Group("/wiki", func() {
					m.Combo("/page/{pageName}").
						Get(repo.GetWikiPage).
						Patch(mustNotBeArchived, reqToken(), reqRepoWriter(unit.TypeWiki), bind(api.CreateWikiPageOptions{}), repo.EditWikiPage).
						Delete(mustNotBeArchived, reqToken(), reqRepoWriter(unit.TypeWiki), repo.DeleteWikiPage)
					m.Get("/revisions/{pageName}", repo.ListPageRevisions)
					m.Post("/new", reqToken(), mustNotBeArchived, reqRepoWriter(unit.TypeWiki), bind(api.CreateWikiPageOptions{}), repo.NewWikiPage)
					m.Get("/pages", repo.ListWikiPages)
				}, mustEnableWiki)
				m.Post("/markup", reqToken(), bind(api.MarkupOption{}), misc.Markup)
				m.Post("/markdown", reqToken(), bind(api.MarkdownOption{}), misc.Markdown)
				m.Post("/markdown/raw", reqToken(), misc.MarkdownRaw)
				m.Get("/stargazers", reqStarsEnabled(), repo.ListStargazers)
				m.Get("/subscribers", repo.ListSubscribers)
				m.Group("/subscription", func() {
					m.Get("", user.IsWatching)
					m.Put("", user.Watch)
					m.Delete("", user.Unwatch)
				}, reqToken())
				m.Group("/releases", func() {
					m.Combo("").Get(repo.ListReleases).
						Post(reqToken(), reqRepoWriter(unit.TypeReleases), context.ReferencesGitRepo(), bind(api.CreateReleaseOption{}), repo.CreateRelease)
					m.Combo("/latest").Get(repo.GetLatestRelease)
					m.Group("/{id}", func() {
						m.Combo("").Get(repo.GetRelease).
							Patch(reqToken(), reqRepoWriter(unit.TypeReleases), context.ReferencesGitRepo(), bind(api.EditReleaseOption{}), repo.EditRelease).
							Delete(reqToken(), reqRepoWriter(unit.TypeReleases), repo.DeleteRelease)
						m.Group("/assets", func() {
							m.Combo("").Get(repo.ListReleaseAttachments).
								Post(reqToken(), reqRepoWriter(unit.TypeReleases), repo.CreateReleaseAttachment)
							m.Combo("/{attachment_id}").Get(repo.GetReleaseAttachment).
								Patch(reqToken(), reqRepoWriter(unit.TypeReleases), bind(api.EditAttachmentOptions{}), repo.EditReleaseAttachment).
								Delete(reqToken(), reqRepoWriter(unit.TypeReleases), repo.DeleteReleaseAttachment)
						})
					})
					m.Group("/tags", func() {
						m.Combo("/{tag}").
							Get(repo.GetReleaseByTag).
							Delete(reqToken(), reqRepoWriter(unit.TypeReleases), repo.DeleteReleaseByTag)
					})
				}, reqRepoReader(unit.TypeReleases), mustNotBeArchived)
				m.Post("/mirror-sync", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, repo.MirrorSync)
				m.Post("/push_mirrors-sync", reqAdmin(), reqToken(), mustNotBeArchived, repo.PushMirrorSync)
				m.Group("/push_mirrors", func() {
					m.Combo("").Get(repo.ListPushMirrors).
						Post(mustNotBeArchived, bind(api.CreatePushMirrorOption{}), repo.AddPushMirror)
					m.Combo("/{name}").
						Delete(mustNotBeArchived, repo.DeletePushMirrorByRemoteName).
						Get(repo.GetPushMirrorByName)
					m.Post("/{name}/host_key", mustNotBeArchived, bind(api.SlithubMirrorHostKeyOption{}), slithub.AcceptMirrorHostKey) // slithub: BR-REPO-03-029
				}, reqAdmin(), reqToken())

				m.Get("/editorconfig/{filename}", context.ReferencesGitRepo(), context.RepoRefForAPI, reqRepoReader(unit.TypeCode), repo.GetEditorconfig)
				m.Group("/pulls", func() {
					m.Combo("").Get(repo.ListPullRequests).
						Post(reqToken(), mustNotBeArchived, bind(api.CreatePullRequestOption{}), repo.CreatePullRequest)
					m.Get("/pinned", repo.ListPinnedPullRequests)
					m.Post("/comments/{id}/resolve", reqToken(), mustNotBeArchived, repo.ResolvePullReviewComment)
					m.Post("/comments/{id}/unresolve", reqToken(), mustNotBeArchived, repo.UnresolvePullReviewComment)
					m.Group("/{index}", func() {
						m.Combo("").Get(repo.GetPullRequest).
							Patch(reqToken(), bind(api.EditPullRequestOption{}), repo.EditPullRequest)
						m.Get(".{diffType:diff|patch}", repo.DownloadPullDiffOrPatch)
						m.Post("/update", reqToken(), repo.UpdatePullRequest)
						m.Get("/commits", repo.GetPullRequestCommits)
						m.Get("/files", repo.GetPullRequestFiles)
						m.Combo("/merge_queue").Get(slithub.GetMergeQueueEntry).Post(reqToken(), mustNotBeArchived, slithub.AddMergeQueueEntry).Delete(reqToken(), mustNotBeArchived, slithub.RemoveMergeQueueEntry) // slithub: BR-CR-05-019
						m.Post("/merge_queue/jump", reqToken(), mustNotBeArchived, slithub.JumpMergeQueueEntry)                                                                                                      // slithub: BR-CR-05-019
						m.Combo("/merge").Get(repo.IsPullRequestMerged).
							Post(reqToken(), mustNotBeArchived, bind(forms.MergePullRequestForm{}), repo.MergePullRequest).
							Delete(reqToken(), mustNotBeArchived, repo.CancelScheduledAutoMerge)
						m.Group("/reviews", func() {
							m.Combo("").
								Get(repo.ListPullReviews).
								Post(reqToken(), bind(api.CreatePullReviewOptions{}), repo.CreatePullReview)
							m.Group("/{id}", func() {
								m.Combo("").
									Get(repo.GetPullReview).
									Delete(reqToken(), repo.DeletePullReview).
									Post(reqToken(), bind(api.SubmitPullReviewOptions{}), repo.SubmitPullReview)
								m.Combo("/comments").
									Get(repo.GetPullReviewComments)
								m.Post("/dismissals", reqToken(), bind(api.DismissPullReviewOptions{}), repo.DismissPullReview)
								m.Post("/undismissals", reqToken(), repo.UnDismissPullReview)
							})
						})
						m.Combo("/requested_reviewers", reqToken()).
							Delete(bind(api.PullReviewRequestOptions{}), repo.DeleteReviewRequests).
							Post(bind(api.PullReviewRequestOptions{}), repo.CreateReviewRequests)
						m.Post("/comments/{id}/replies", reqToken(), mustNotBeArchived, bind(api.CreatePullReviewCommentReplyOptions{}), repo.CreatePullReviewCommentReply)
					})
					m.Get("/{base}/*", repo.GetPullRequestByBaseHead)
				}, mustAllowPulls, reqRepoReader(unit.TypeCode), context.ReferencesGitRepo())
				m.Group("/statuses", func() { // "/statuses/{sha}" only accepts commit ID
					m.Combo("/{sha}").Get(repo.GetCommitStatuses).
						Post(reqToken(), reqRepoWriter(unit.TypeCode), bind(api.CreateStatusOption{}), repo.NewCommitStatus)
				}, reqRepoReader(unit.TypeCode))
				m.Post("/code_scanning/sarifs/{sha}", reqToken(), reqRepoWriter(unit.TypeCode), mustNotBeArchived, slithub.ImportScanResults) // slithub: BR-CR-02-019
				m.Group("/commits", func() {
					m.Group("", func() {
						m.Get("", repo.GetAllCommits)
						m.Get("/{sha}", repo.GetSingleCommit) // GitHub-compatible endpoint
						m.Get("/{sha}.{diffType:diff|patch}", repo.DownloadCommitDiffOrPatch)
						m.Get("/{sha}/comments", slithub.ListCommitComments)       // slithub: BR-REPO-02-053
						m.Get("/{sha}/discussions", slithub.ListCommitDiscussions) // slithub: BR-REPO-02-053
						m.Get("/{sha}/pulls", slithub.ListCommitPullRequests)      // slithub: BR-REPO-02-053
					}, context.ReferencesGitRepo(true))
					m.PathGroup("/*", func(g *web.RouterPathGroup) {
						// Mis-configured reverse proxy might decode the `%2F` to slash ahead, so we need to support both formats (escaped, unescaped) here.
						// It also matches GitHub's behavior
						g.MatchPath("GET", "/<ref:*>/status", repo.GetCombinedCommitStatusByRef)
						g.MatchPath("GET", "/<ref:*>/statuses", repo.GetCommitStatusesByRef)
						g.MatchPath("GET", "/<sha>/pull", repo.GetCommitPullRequest)
					})
				}, reqRepoReader(unit.TypeCode))
				m.Group("/git", func() {
					m.Group("/commits", func() {
						m.Get("/{sha}", repo.GetSingleCommit)
						m.Get("/{sha}.{diffType:diff|patch}", repo.DownloadCommitDiffOrPatch)
					})
					m.Get("/refs", repo.GetGitAllRefs)
					m.Get("/refs/*", repo.GetGitRefs)
					m.Get("/trees/{sha}", repo.GetTree)
					m.Get("/blobs/{sha}", repo.GetBlob)
					m.Get("/tags/{sha}", repo.GetAnnotatedTag)
					m.Get("/notes/{sha}", repo.GetNote)
				}, context.ReferencesGitRepo(true), reqRepoReader(unit.TypeCode))
				m.Post("/diffpatch", mustEnableEditor, reqToken(), bind(api.ApplyDiffPatchFileOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, repo.ApplyDiffPatch)
				m.Post("/cherrypick/{sha}", mustEnableEditor, reqToken(), bind(api.SlithubCherryPickOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, slithub.CherryPick) // slithub: BR-REPO-02-053
				m.Post("/revert/{sha}", mustEnableEditor, reqToken(), bind(api.SlithubCherryPickOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, slithub.Revert)         // slithub: BR-REPO-02-053
				m.Group("/contents", func() {
					m.Get("", repo.GetContentsList)
					m.Get("/*", repo.GetContents)
					m.Group("", func() {
						// "change file" operations, need permission to write to the target branch provided by the form
						m.Post("", bind(api.ChangeFilesOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, repo.ChangeFiles)
						m.Group("/*", func() {
							m.Post("", bind(api.CreateFileOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, repo.CreateFile)
							m.Put("", bind(api.UpdateFileOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, repo.UpdateFile)
							m.Delete("", bind(api.DeleteFileOptions{}), repo.ReqChangeRepoFileOptionsAndCheck, repo.DeleteFile)
						})
					}, mustEnableEditor, reqToken())
				}, reqRepoReader(unit.TypeCode), context.ReferencesGitRepo())
				m.Group("/contents-ext", func() {
					m.Get("", repo.GetContentsExt)
					m.Get("/*", repo.GetContentsExt)
				}, reqRepoReader(unit.TypeCode), context.ReferencesGitRepo())
				m.Combo("/file-contents", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo()).
					Get(repo.GetFileContentsGet).
					Post(bind(api.GetFilesOptions{}), repo.GetFileContentsPost) // the POST method requires "write" permission, so we also support "GET" method above
				m.Get("/signing-key.gpg", misc.SigningKeyGPG)
				m.Get("/signing-key.pub", misc.SigningKeySSH)
				m.Group("/topics", func() {
					m.Combo("").Get(repo.ListTopics).
						Put(reqToken(), reqAdmin(), mustNotBeArchived, bind(api.RepoTopicOptions{}), repo.UpdateTopics)
					m.Group("/{topic}", func() {
						m.Combo("").Put(reqToken(), mustNotBeArchived, repo.AddTopic).
							Delete(reqToken(), mustNotBeArchived, repo.DeleteTopic)
					}, reqAdmin())
				}, reqAnyRepoReader())
				m.Get("/issue_templates", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(), repo.GetIssueTemplates)
				m.Get("/issue_config", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(), repo.GetIssueConfig)
				m.Get("/issue_config/validate", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(), repo.ValidateIssueConfig)
				m.Get("/languages", reqRepoReader(unit.TypeCode), repo.GetLanguages)
				m.Get("/licenses", reqRepoReader(unit.TypeCode), repo.GetLicenses)
				m.Get("/activities/feeds", repo.ListRepoActivityFeeds)
				m.Get("/new_pin_allowed", repo.AreNewIssuePinsAllowed)
				m.Group("/avatar", func() {
					m.Post("", bind(api.UpdateRepoAvatarOption{}), repo.UpdateAvatar)
					m.Delete("", repo.DeleteAvatar)
				}, reqAdmin(), reqToken())

				m.Methods("HEAD,GET", "/{ball_type:tarball|zipball|bundle}/*", reqRepoReader(unit.TypeCode), context.ReferencesGitRepo(true), repo.DownloadArchive)
			}, repoAssignment(), checkTokenPublicOnly())
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository))

		// Artifacts direct download endpoint authenticates via signed url
		// it is protected by the "sig" parameter (to help to access private repo), so no need to use other middlewares
		m.Get("/repos/{username}/{reponame}/actions/artifacts/{artifact_id}/zip/raw", repo.DownloadArtifactRaw)

		// Notifications (requires notifications scope)
		m.Group("/repos", func() {
			m.Group("/{username}/{reponame}", func() {
				m.Combo("/notifications", reqToken()).
					Get(notify.ListRepoNotifications).
					Put(notify.ReadRepoNotifications)
			}, repoAssignment(), checkTokenPublicOnly())
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryNotification))

		// Issue (requires issue scope)
		m.Group("/repos", func() {
			m.Get("/issues/search", slithub.RequireExploreSignIn, repo.SearchIssues) // slithub: BR-SEARCH-05-003

			m.Group("/{username}/{reponame}", func() {
				m.Group("/issues", func() {
					m.Combo("").Get(repo.ListIssues).
						Post(reqToken(), bind(api.CreateIssueOption{}), reqRepoReader(unit.TypeIssues), repo.CreateIssue)
					m.Get("/pinned", reqRepoReader(unit.TypeIssues), repo.ListPinnedIssues)
					m.Group("/comments", func() {
						m.Get("", repo.ListRepoIssueComments)
						m.Group("/{id}", func() {
							m.Combo("").
								Get(repo.GetIssueComment).
								Patch(reqToken(), bind(api.EditIssueCommentOption{}), repo.EditIssueComment).
								Delete(reqToken(), repo.DeleteIssueComment)
							m.Combo("/reactions").
								Get(repo.GetIssueCommentReactions).
								Post(reqToken(), bind(api.EditReactionOption{}), repo.PostIssueCommentReaction).
								Delete(reqToken(), bind(api.EditReactionOption{}), repo.DeleteIssueCommentReaction)
							m.Group("/assets", func() {
								m.Combo("").
									Get(repo.ListIssueCommentAttachments).
									Post(reqToken(), repo.CreateIssueCommentAttachment)
								m.Combo("/{attachment_id}").
									Get(repo.GetIssueCommentAttachment).
									Patch(reqToken(), bind(api.EditAttachmentOptions{}), repo.EditIssueCommentAttachment).
									Delete(reqToken(), repo.DeleteIssueCommentAttachment)
							}, mustEnableAttachments)
						})
					})
					m.Group("/{index}", func() {
						m.Combo("").Get(repo.GetIssue).
							Patch(reqToken(), bind(api.EditIssueOption{}), repo.EditIssue).
							Delete(reqToken(), reqAdmin(), context.ReferencesGitRepo(), repo.DeleteIssue)
						m.Combo("/assignees").
							Post(reqToken(), bind(api.IssueAssigneesOption{}), repo.AddIssueAssignees).
							Delete(reqToken(), bind(api.IssueAssigneesOption{}), repo.DeleteIssueAssignees)
						m.Get("/assignees/{assignee}", repo.CheckIssueAssignee)
						m.Group("/comments", func() {
							m.Combo("").Get(repo.ListIssueComments).
								Post(reqToken(), bind(api.CreateIssueCommentOption{}), repo.CreateIssueComment)
							m.Combo("/{id}", reqToken()).Patch(bind(api.EditIssueCommentOption{}), repo.EditIssueCommentDeprecated).
								Delete(repo.DeleteIssueCommentDeprecated)
						})
						m.Get("/timeline", repo.ListIssueCommentsAndTimeline)
						m.Group("/labels", func() {
							m.Combo("").Get(repo.ListIssueLabels).
								Post(reqToken(), bind(api.IssueLabelsOption{}), repo.AddIssueLabels).
								Put(reqToken(), bind(api.IssueLabelsOption{}), repo.ReplaceIssueLabels).
								Delete(reqToken(), repo.ClearIssueLabels)
							m.Delete("/{id}", reqToken(), repo.DeleteIssueLabel)
						})
						m.Group("/times", func() {
							m.Combo("").
								Get(repo.ListTrackedTimes).
								Post(bind(api.AddTimeOption{}), repo.AddTime).
								Delete(repo.ResetIssueTime)
							m.Delete("/{id}", repo.DeleteTime)
						}, reqToken())
						m.Combo("/deadline").Post(reqToken(), bind(api.EditDeadlineOption{}), repo.UpdateIssueDeadline)
						m.Group("/stopwatch", func() {
							m.Post("/start", repo.StartIssueStopwatch)
							m.Post("/stop", repo.StopIssueStopwatch)
							m.Delete("/delete", repo.DeleteIssueStopwatch)
						}, reqToken())
						m.Group("/subscriptions", func() {
							m.Get("", repo.GetIssueSubscribers)
							m.Get("/check", reqToken(), repo.CheckIssueSubscription)
							m.Put("/{user}", reqToken(), repo.AddIssueSubscription)
							m.Delete("/{user}", reqToken(), repo.DelIssueSubscription)
						})
						m.Combo("/reactions").
							Get(repo.GetIssueReactions).
							Post(reqToken(), bind(api.EditReactionOption{}), repo.PostIssueReaction).
							Delete(reqToken(), bind(api.EditReactionOption{}), repo.DeleteIssueReaction)
						m.Group("/assets", func() {
							m.Combo("").
								Get(repo.ListIssueAttachments).
								Post(reqToken(), repo.CreateIssueAttachment)
							m.Combo("/{attachment_id}").
								Get(repo.GetIssueAttachment).
								Patch(reqToken(), bind(api.EditAttachmentOptions{}), repo.EditIssueAttachment).
								Delete(reqToken(), repo.DeleteIssueAttachment)
						}, mustEnableAttachments)
						m.Combo("/dependencies").
							Get(repo.GetIssueDependencies).
							Post(reqToken(), bind(api.IssueMeta{}), repo.CreateIssueDependency).
							Delete(reqToken(), bind(api.IssueMeta{}), repo.RemoveIssueDependency)
						m.Combo("/blocks").
							Get(repo.GetIssueBlocks).
							Post(reqToken(), bind(api.IssueMeta{}), repo.CreateIssueBlocking).
							Delete(reqToken(), bind(api.IssueMeta{}), repo.RemoveIssueBlocking)
						m.Group("/pin", func() {
							m.Combo("").
								Post(reqToken(), reqAdmin(), repo.PinIssue).
								Delete(reqToken(), reqAdmin(), repo.UnpinIssue)
							m.Patch("/{position}", reqToken(), reqAdmin(), repo.MoveIssuePin)
						})
						m.Group("/lock", func() {
							m.Combo("").
								Put(bind(api.LockIssueOption{}), repo.LockIssue).
								Delete(repo.UnlockIssue)
						}, reqToken(), reqAdmin())
					})
				}, mustEnableIssuesOrPulls)
				m.Group("/labels", func() {
					m.Combo("").Get(repo.ListLabels).
						Post(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), bind(api.CreateLabelOption{}), repo.CreateLabel)
					m.Combo("/{id}").Get(repo.GetLabel).
						Patch(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), bind(api.EditLabelOption{}), repo.EditLabel).
						Delete(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), repo.DeleteLabel)
				})
				m.Group("/milestones", func() {
					m.Combo("").Get(repo.ListMilestones).
						Post(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), bind(api.CreateMilestoneOption{}), repo.CreateMilestone)
					m.Combo("/{id}").Get(repo.GetMilestone).
						Patch(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), bind(api.EditMilestoneOption{}), repo.EditMilestone).
						Delete(reqToken(), reqRepoWriter(unit.TypeIssues, unit.TypePullRequests), repo.DeleteMilestone)
				})
				m.Group("/projects", func() {
					addProjectRoutes(m, reqToken(), reqRepoWriter(unit.TypeProjects))
				}, reqRepoReader(unit.TypeProjects), mustEnableRepoProjects)
			}, repoAssignment(), checkTokenPublicOnly(), mustNotBeArchived)
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryIssue))

		// NOTE: these are Gitea package management API - see packages.CommonRoutes and packages.DockerContainerRoutes for endpoints that implement package manager APIs
		m.Group("/packages/{username}", func() {
			m.Group("/{type}/{name}", func() {
				m.Get("/", packages.ListPackageVersions)
				m.Delete("", reqPackageAccess(perm.AccessModeWrite), packages.DeletePackage)

				m.Group("/{version}", func() {
					m.Get("", packages.GetPackage)
					m.Delete("", reqPackageAccess(perm.AccessModeWrite), packages.DeletePackageVersion)
					m.Get("/files", packages.ListPackageFiles)
				})

				m.Group("/-", func() {
					m.Get("/latest", packages.GetLatestPackageVersion)
					m.Post("/link/{repo_name}", reqPackageAccess(perm.AccessModeWrite), packages.LinkPackage)
					m.Post("/unlink", reqPackageAccess(perm.AccessModeWrite), packages.UnlinkPackage)
				})
			})

			m.Get("/", packages.ListPackages)
		}, reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryPackage), context.UserAssignmentAPI(), context.PackageAssignmentAPI(), reqPackageAccess(perm.AccessModeRead), checkTokenPublicOnly())

		// Organizations
		m.Group("/users/{username}/orgs", func() {
			m.Get("", reqToken(), org.ListUserOrgs)
			m.Get("/{org}/permissions", reqToken(), org.GetUserOrgsPermissions)
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryUser, auth_model.AccessTokenScopeCategoryOrganization), context.UserAssignmentAPI(), checkTokenPublicOnly(), individualPermsChecker)
		m.Post("/orgs", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), reqToken(), rejectPublicOnly(), bind(api.CreateOrgOption{}), org.Create)
		m.Get("/orgs", tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), org.GetAll)
		m.Group("/orgs/{org}", func() {
			m.Combo("").Get(org.Get).
				Patch(reqToken(), reqOrgOwnership(), bind(api.EditOrgOption{}), org.Edit).
				Delete(reqToken(), reqOrgOwnership(), org.Delete)
			m.Post("/rename", reqToken(), reqOrgOwnership(), bind(api.RenameOrgOption{}), org.Rename)
			m.Get("/limits", reqToken(), slithub.ListOrgLimits)                                                                                                                                                                                                                                                                                                                                                     // slithub: BR-PLANS-06-031
			m.Get("/placeholders", reqToken(), reqOrgOwnership(), rejectPublicOnly(), slithub.ListOrgPlaceholders)                                                                                                                                                                                                                                                                                                  // slithub: BR-MIG-04-001
			m.Post("/placeholders/reassign", reqToken(), reqOrgOwnership(), rejectPublicOnly(), bind(api.SlithubPlaceholderReassignOption{}), slithub.BulkReassignPlaceholders)                                                                                                                                                                                                                                     // slithub: BR-MIG-04-008
			m.Combo("/placeholders/{placeholder}/reassign", reqToken(), reqOrgOwnership(), rejectPublicOnly()).Post(bind(api.SlithubReassignOption{}), slithub.ReassignOrgPlaceholder).Delete(slithub.CancelOrgPlaceholderReassignment)                                                                                                                                                                             // slithub: BR-MIG-04-007
			m.Combo("/service_accounts", reqToken(), reqOrgOwnership(), rejectPublicOnly()).Get(slithub.ListOrgServiceAccounts).Post(bind(api.SlithubCreateServiceAccountOption{}), slithub.CreateOrgServiceAccount)                                                                                                                                                                                                // slithub: BR-IAM-05-029
			m.Post("/service_accounts/{username}/tokens", reqToken(), reqBasicOrRevProxyAuth(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, reqOrgOwnership(), rejectPublicOnly(), bind(api.CreateAccessTokenOption{}), slithub.CreateServiceAccountToken)                                                                                                                                   // slithub: BR-IAM-05-029
			m.Combo("/service_accounts/{username}/delegation", reqToken(), reqOrgOwnership(), rejectPublicOnly(), slithub.RefuseRestrictedCredential).Get(slithub.GetServiceAccountDelegation).Put(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, bind(api.SlithubDelegationOption{}), slithub.SetServiceAccountDelegation).Delete(slithub.RefuseTokenAsPassword, slithub.DeleteServiceAccountDelegation) // slithub: BR-GOV-02-008
			m.Combo("/access_tokens", reqToken(), rejectPublicOnly(), slithub.GroupVisible).Get(slithub.ListOrgResourceTokens).Post(reqBasicOrRevProxyAuth(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, bind(api.SlithubCreateResourceTokenOption{}), slithub.CreateOrgResourceToken)                                                                                                      // slithub: BR-IAM-05-013
			m.Combo("/deploy_tokens", reqToken(), reqOrgOwnership(), rejectPublicOnly()).Get(slithub.ListOrgDeployTokens).Post(slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, bind(api.SlithubCreateDeployTokenOption{}), slithub.CreateOrgDeployToken)                                                                                                                                         // slithub: BR-IAM-05-020
			m.Delete("/deploy_tokens/{id}", reqToken(), reqOrgOwnership(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, slithub.DeleteOrgDeployToken)                                                                                                                                                                                                                     // slithub: BR-IAM-05-020
			m.Get("/two_factor_requirement", slithub.GetOrgTwoFactorRequirement)                                                                                                                                                                                                                                                                                                                                    // slithub: BR-IAM-01-025
			m.Combo("/sso_enforcement", reqToken(), reqOrgOwnership(), rejectPublicOnly()).Get(slithub.GetOrgSSOEnforcement).Put(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, bind(api.SlithubSSOEnforcementOption{}), slithub.SetOrgSSOEnforcement)                                                                                                                                                    // slithub: BR-IAM-03-007
			m.Combo("/ip_allowlist", reqToken(), reqOrgOwnership(), rejectPublicOnly()).Get(slithub.ListOrgIPAllow).Post(bind(api.SlithubIPAllowOption{}), slithub.AddOrgIPAllow)                                                                                                                                                                                                                                   // slithub: BR-ORG-04-018
			m.Delete("/ip_allowlist/{id}", reqToken(), reqOrgOwnership(), rejectPublicOnly(), slithub.RemoveOrgIPAllow)                                                                                                                                                                                                                                                                                             // slithub: BR-ORG-04-018
			m.Post("/ip_allowlist/check", reqToken(), reqOrgOwnership(), rejectPublicOnly(), bind(api.SlithubIPAllowCheckOption{}), slithub.CheckOrgIPAllow)                                                                                                                                                                                                                                                        // slithub: BR-ORG-04-018
			m.Combo("/sso_authorizations", reqToken(), rejectPublicOnly(), slithub.RefuseRestrictedCredential).Get(slithub.ListSSOAuthorizations).Put(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, bind(api.SlithubSSOAuthorizationOption{}), slithub.AddSSOAuthorization)                                                                                                                              // slithub: BR-IAM-03-008
			m.Delete("/sso_authorizations/{kind}/{id}", reqToken(), reqBasicOrRevProxyAuth(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, slithub.DeleteSSOAuthorization)                                                                                                                                                                                                // slithub: BR-IAM-03-008
			m.Combo("/sso_revocations", reqToken(), reqOrgOwnership(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword).Get(slithub.OrgListSSORevocations).Post(bind(api.SlithubSSORevokeOption{}), slithub.OrgRevokeSSO)                                                                                                                                                     // slithub: BR-IAM-06-029
			m.Get("/oauth_access", reqToken(), rejectPublicOnly(), slithub.OrgListOAuthAccess)                                                                                                                                                                                                                                                                                                                      // slithub: BR-IAM-05-015
			m.Post("/oauth_access/requests", reqToken(), reqOrgMembership(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, bind(api.SlithubOAuthAccessRequestOption{}), slithub.OrgRequestOAuthAccess)                                                                                                                                                                     // slithub: BR-IAM-05-015
			m.Post("/oauth_access/{app_id}/{decision}", reqToken(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword, slithub.OrgDecideOAuthAccess)                                                                                                                                                                                                                            // slithub: BR-IAM-05-015
			m.Combo("/subgroups").Get(slithub.ListSubgroups).Post(reqToken(), rejectPublicOnly(), slithub.GroupVisible, bind(api.SlithubCreateSubgroupOption{}), slithub.CreateSubgroup)                                                                                                                                                                                                                            // slithub: BR-ORG-01-013
			m.Patch("/group", reqToken(), rejectPublicOnly(), slithub.GroupVisible, bind(api.SlithubMoveGroupOption{}), slithub.MoveGroup)                                                                                                                                                                                                                                                                          // slithub: BR-ORG-01-013
			m.Get("/audit/events", reqToken(), rejectPublicOnly(), slithub.GroupVisible, slithub.ListOrgAuditEvents)                                                                                                                                                                                                                                                                                                // slithub: BR-GOV-02-018
			m.Group("/audit/streams", func() {                                                                                                                                                                                                                                                                                                                                                                      // slithub: BR-GOV-02-021
				m.Combo("").Get(slithub.ListOrgAuditStreams).Post(rejectPublicOnly(), bind(api.SlithubCreateAuditStreamOption{}), slithub.CreateOrgAuditStream)                                                          // slithub: BR-GOV-02-021
				m.Combo("/{id}").Get(slithub.GetOrgAuditStream).Patch(rejectPublicOnly(), bind(api.SlithubEditAuditStreamOption{}), slithub.EditOrgAuditStream).Delete(rejectPublicOnly(), slithub.DeleteOrgAuditStream) // slithub: BR-GOV-02-021
				m.Post("/{id}/rotate_secret", rejectPublicOnly(), slithub.RotateOrgAuditStreamSecret)                                                                                                                    // slithub: BR-GOV-02-021
			}, reqToken(), rejectPublicOnly(), slithub.GroupVisible) // slithub: BR-GOV-02-021
			m.Combo("/limits/{key}", reqToken(), rejectPublicOnly()).Put(slithub.SetOrgLimit).Delete(slithub.UnsetOrgLimit)        // slithub: BR-PLANS-06-031
			m.Combo("/limits/{key}/lock", reqToken(), rejectPublicOnly()).Put(slithub.LockOrgLimit).Delete(slithub.UnlockOrgLimit) // slithub: BR-PLANS-06-031
			m.Combo("/repos").Get(user.ListOrgRepos).
				Post(reqToken(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), rejectPublicOnly(), bind(api.CreateRepoOption{}), repo.CreateOrgRepo).
				Delete(reqToken(), reqOrgOwnership(), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository), org.DeleteOrgRepos)
			m.Group("/members", func() {
				m.Get("", reqToken(), org.ListMembers)
				m.Combo("/{username}").Get(reqToken(), org.IsMember).
					Delete(reqToken(), reqOrgOwnership(), slithub.RefuseOwnerSelfChange, org.DeleteMember) // slithub: BR-IAM-04-006
			}, reqOrgVisible())
			addActionsRoutes(
				m,
				reqOrgMembership(),
				reqOrgOwnership(),
				org.NewAction(),
			)
			m.Group("/public_members", func() {
				m.Get("", org.ListPublicMembers)
				m.Combo("/{username}").Get(org.IsPublicMember).
					Put(reqToken(), reqOrgMembership(), org.PublicizeMember).
					Delete(reqToken(), reqOrgMembership(), org.ConcealMember)
			}, reqOrgVisible())
			m.Group("/teams", func() {
				m.Get("", org.ListTeams)
				m.Post("", rejectPublicOnly(), bind(api.CreateTeamOption{}), slithub.ReqTeamCreate, org.CreateTeam) // slithub: BR-IAM-04-028
				m.Get("/search", org.SearchTeam)
			}, reqToken(), reqOrgMembership())
			m.Group("/projects", func() {
				addProjectRoutes(m, reqToken(), reqProjectsUnitAccess(perm.AccessModeWrite))
			}, reqProjectsUnitAccess(perm.AccessModeRead), tokenRequiresScopes(auth_model.AccessTokenScopeCategoryIssue))
			m.Group("/labels", func() {
				m.Get("", org.ListLabels)
				m.Post("", reqToken(), reqOrgOwnership(), bind(api.CreateLabelOption{}), org.CreateLabel)
				m.Combo("/{id}").Get(reqToken(), org.GetLabel).
					Patch(reqToken(), reqOrgOwnership(), bind(api.EditLabelOption{}), org.EditLabel).
					Delete(reqToken(), reqOrgOwnership(), org.DeleteLabel)
			}, reqOrgVisible())
			m.Group("/hooks", func() {
				m.Combo("").Get(org.ListHooks).
					Post(bind(api.CreateHookOption{}), org.CreateHook)
				m.Combo("/{id}").Get(org.GetHook).
					Patch(bind(api.EditHookOption{}), org.EditHook).
					Delete(org.DeleteHook)
			}, reqToken(), reqOrgOwnership(), reqWebhooksEnabled())
			m.Group("/avatar", func() {
				m.Post("", bind(api.UpdateUserAvatarOption{}), org.UpdateAvatar)
				m.Delete("", org.DeleteAvatar)
			}, reqToken(), reqOrgOwnership())
			m.Get("/activities/feeds", org.ListOrgActivityFeeds)

			m.Group("/blocks", func() {
				m.Get("", org.ListBlocks)
				m.Group("/{username}", func() {
					m.Get("", org.CheckUserBlock)
					m.Put("", org.BlockUser)
					m.Delete("", org.UnblockUser)
				})
			}, reqToken(), reqOrgOwnership())
			m.Post("/owners", reqToken(), reqOrgOwnership(), rejectPublicOnly(), bind(api.SlithubPromoteOwnersOption{}), slithub.PromoteOwners) // slithub: BR-IAM-04-006
			m.Group("/all_repo_roles", func() {                                                                                                 // slithub: BR-IAM-04-005
				m.Get("", slithub.ListAllRepoRoles)                                                                                                                                // slithub: BR-IAM-04-005
				m.Combo("/{username}").Put(rejectPublicOnly(), bind(api.SlithubAllRepoRoleOption{}), slithub.SetAllRepoRole).Delete(rejectPublicOnly(), slithub.RemoveAllRepoRole) // slithub: BR-IAM-04-005
			}, reqToken(), reqOrgOwnership(), rejectPublicOnly()) // slithub: BR-IAM-04-005
			m.Combo("/memberships", reqToken(), rejectPublicOnly()).Get(slithub.ListGroupMemberships).Post(bind(api.SlithubAddMembershipOption{}), slithub.AddGroupMembership)     // slithub: BR-ORG-02-012
			m.Combo("/invitations", reqToken(), rejectPublicOnly()).Get(slithub.ListOrgInvitations).Post(bind(api.SlithubCreateInvitationOption{}), slithub.CreateOrgInvitation)   // slithub: BR-ORG-02-005
			m.Delete("/invitations/{id}", reqToken(), rejectPublicOnly(), slithub.DeleteOrgInvitation)                                                                             // slithub: BR-ORG-02-005
			m.Delete("/invitations", reqToken(), rejectPublicOnly(), slithub.CancelOrgInvitationsFor)                                                                              // slithub: BR-IAM-04-024
			m.Combo("/shares", reqToken(), rejectPublicOnly()).Get(slithub.ListOrgShares).Post(bind(api.SlithubCreateShareOption{}), slithub.CreateOrgShare)                       // slithub: BR-ORG-02-027
			m.Delete("/shares/{group_id}", reqToken(), rejectPublicOnly(), slithub.DeleteOrgShare)                                                                                 // slithub: BR-ORG-02-027
			m.Combo("/share_policy", reqToken(), rejectPublicOnly()).Get(slithub.GroupVisible, slithub.GetSharePolicy).Put(bind(api.SlithubSharePolicy{}), slithub.SetSharePolicy) // slithub: BR-ORG-02-027
			m.Group("/roles", func() {                                                                                                                                             // slithub: BR-IAM-04-013
				m.Combo("").Get(slithub.GroupVisible, slithub.ListOrgRoles).Post(rejectPublicOnly(), bind(api.SlithubCreateRoleOption{}), slithub.CreateOrgRole)       // slithub: BR-IAM-04-013
				m.Combo("/{role}").Patch(rejectPublicOnly(), bind(api.SlithubEditRoleOption{}), slithub.EditOrgRole).Delete(rejectPublicOnly(), slithub.DeleteOrgRole) // slithub: BR-IAM-04-013
				m.Combo("/{role}/users/{username}").Put(rejectPublicOnly(), slithub.AssignOrgRoleUser).Delete(rejectPublicOnly(), slithub.UnassignOrgRoleUser)         // slithub: BR-IAM-04-001
				m.Combo("/{role}/teams/{teamid}").Put(rejectPublicOnly(), slithub.AssignOrgRoleTeam).Delete(rejectPublicOnly(), slithub.UnassignOrgRoleTeam)           // slithub: BR-IAM-04-001
				m.Get("/{role}", slithub.GroupVisible, slithub.GetOrgRole)                                                                                             // slithub: BR-IAM-04-016
				m.Get("/{role}/assignments", slithub.GroupVisible, slithub.ListOrgRoleAssignments)                                                                     // slithub: BR-IAM-04-016
				m.Combo("/{role}/groups/{group_id}").Put(rejectPublicOnly(), slithub.AssignOrgRoleGroup).Delete(rejectPublicOnly(), slithub.UnassignOrgRoleGroup)      // slithub: BR-IAM-04-016
				m.Put("/{role}/directory_groups", rejectPublicOnly(), bind(api.SlithubDirectoryGroupOption{}), slithub.AssignOrgRoleDirGroup)                          // slithub: BR-IAM-04-016
				m.Delete("/{role}/directory_groups/{dirgroup_id}", rejectPublicOnly(), slithub.UnassignOrgRoleDirGroup)                                                // slithub: BR-IAM-04-016
			}, reqToken()) // slithub: BR-IAM-04-013
			m.Delete("/role_assignments/users/{username}", reqToken(), rejectPublicOnly(), slithub.UnassignAllOrgUser) // slithub: BR-IAM-04-016
			m.Delete("/role_assignments/teams/{teamid}", reqToken(), rejectPublicOnly(), slithub.UnassignAllOrgTeam)   // slithub: BR-IAM-04-016
			m.Group("/outside_collaborators", func() {                                                                 // slithub: BR-IAM-04-024
				m.Get("", slithub.ListOutsideCollaborators)                                                                           // slithub: BR-IAM-04-024
				m.Put("/{username}", rejectPublicOnly(), bind(api.SlithubConvertOutsideOption{}), slithub.ConvertToOutside)           // slithub: BR-IAM-04-024
				m.Post("/{username}/membership", rejectPublicOnly(), bind(api.SlithubConvertMemberOption{}), slithub.ConvertToMember) // slithub: BR-IAM-04-024
			}, reqToken(), reqOrgOwnership()) // slithub: BR-IAM-04-024
			m.Group("/former_members", func() { // slithub: BR-IAM-04-024
				m.Get("", slithub.ListFormerMembers)                                         // slithub: BR-IAM-04-024
				m.Post("/{username}/reinstate", rejectPublicOnly(), slithub.ReinstateMember) // slithub: BR-IAM-04-024
			}, reqToken(), reqOrgOwnership()) // slithub: BR-IAM-04-024
			m.Combo("/apps", reqToken()).Get(slithub.ListOrgApps).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubAppOption{}), slithub.CreateOrgApp)                            // slithub: BR-API-04-001
			m.Combo("/installations", reqToken()).Get(slithub.ListOrgInstallations).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubInstallationOption{}), slithub.InstallOnOrg) // slithub: BR-API-04-005
			m.Delete("/installations/{id}", reqToken(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.UninstallOrg)                                                                                                                                        // slithub: BR-API-04-005
			m.Post("/installations/{id}/permissions/approve", reqToken(), reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.ApproveOrgPermissions)                                                    // slithub: BR-API-04-005
			m.Combo("/installation_requests", reqToken()).Get(slithub.ListOrgInstallRequests).Post(rejectPublicOnly(), slithub.RefuseRestrictedCredential, bind(api.CreateSlithubInstallationOption{}), slithub.CreateOrgInstallRequest)                                     // slithub: BR-API-04-005
			m.Post("/installation_requests/{id}/approve", reqToken(), reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.ApproveOrgInstallRequest)                                                     // slithub: BR-API-04-005
			m.Post("/installation_requests/{id}/deny", reqToken(), rejectPublicOnly(), slithub.RefuseRestrictedCredential, slithub.DenyOrgInstallRequest)                                                                                                                    // slithub: BR-API-04-005
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), orgAssignment(true), checkTokenPublicOnly(), slithub.RefusePendingGroup) // slithub: BR-ORG-01-028
		m.Group("/orgs/{org}/deletion", func() { // slithub: BR-ORG-01-028
			m.Get("", slithub.GetGroupDeletion)                                                                       // slithub: BR-ORG-01-028
			m.Post("/restore", reqToken(), rejectPublicOnly(), slithub.RestoreGroup)                                  // slithub: BR-ORG-01-030
			m.Post("/purge", reqToken(), rejectPublicOnly(), bind(api.SlithubPurgeGroupOption{}), slithub.PurgeGroup) // slithub: BR-ORG-01-029
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), orgAssignment(true), checkTokenPublicOnly(), slithub.GroupVisible) // slithub: BR-ORG-01-028
		m.Group("/teams/{teamid}", func() {
			m.Combo("").Patch(reqToken(), rejectPublicOnly(), bind(api.EditTeamOption{}), slithub.ReqTeamEdit, org.EditTeam).Delete(reqToken(), reqOrgOwnership(), org.DeleteTeam) // slithub: BR-IAM-04-027
			m.Group("", func() {
				m.Get("", org.GetTeam)
				m.Group("/members", func() {
					m.Get("", reqOrgMembership(), org.GetTeamMembers)
					m.Combo("/{username}").Get(reqOrgMembership(), org.GetTeamMember)
				})
				m.Get("/maintainers", reqOrgMembership(), slithub.ListTeamMaintainers) // slithub: BR-IAM-04-027
				m.Get("/parent", reqOrgMembership(), slithub.GetTeamParent)            // slithub: BR-IAM-04-028
				m.Group("/repos", func() {
					m.Get("", org.GetTeamRepos)
					m.Combo("/{org}/{reponame}").Get(org.GetTeamRepo)
				})
				m.Get("/activities/feeds", org.ListTeamActivityFeeds)
			}, reqTeamReadAccess())
			m.Group("/members", func() {
				m.Combo("/{username}").Put(reqToken(), rejectPublicOnly(), slithub.ReqTeamMemberChange, org.AddTeamMember).Delete(reqToken(), rejectPublicOnly(), slithub.ReqTeamMemberChange, org.RemoveTeamMember) // slithub: BR-IAM-04-027
			})
			m.Combo("/maintainers/{username}").Put(reqToken(), rejectPublicOnly(), slithub.AddTeamMaintainer).Delete(reqToken(), rejectPublicOnly(), slithub.RemoveTeamMaintainer) // slithub: BR-IAM-04-027
			m.Put("/parent", reqToken(), rejectPublicOnly(), bind(api.SlithubTeamParentOption{}), slithub.SetTeamParent)                                                           // slithub: BR-IAM-04-028
			m.Group("/repos", func() {
				m.Combo("/{org}/{reponame}").
					Put(reqToken(), reqTeamMembership(), org.AddTeamRepository).
					Delete(reqToken(), reqTeamMembership(), org.RemoveTeamRepository)
			})
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryOrganization), orgAssignment(false, true), reqToken(), checkTokenPublicOnly(), slithub.RefusePendingGroup) // slithub: BR-ORG-01-028

		m.Group("/admin", func() {
			m.Get("/encryption_at_rest", slithub.GetEncryptionAtRest)                                                                                                                                                   // slithub: NFR-014
			m.Get("/credentials", slithub.AdminListCredentials)                                                                                                                                                         // slithub: BR-IAM-06-027
			m.Get("/credentials/counts", slithub.AdminCredentialCounts)                                                                                                                                                 // slithub: BR-IAM-06-027
			m.Get("/credentials/export", slithub.AdminExportCredentials)                                                                                                                                                // slithub: BR-IAM-06-027
			m.Post("/credentials/bulk_delete", bind(api.SlithubCredentialBulkDeleteOption{}), slithub.AdminBulkDeleteCredentials)                                                                                       // slithub: BR-IAM-06-030
			m.Delete("/credentials/{type}/{id}", slithub.AdminRevokeCredential)                                                                                                                                         // slithub: BR-IAM-06-027
			m.Combo("/service_accounts").Get(slithub.AdminListServiceAccounts).Post(bind(api.SlithubCreateServiceAccountOption{}), slithub.AdminCreateServiceAccount)                                                   // slithub: BR-IAM-05-029
			m.Combo("/service_accounts/{username}").Patch(bind(api.SlithubRenameServiceAccountOption{}), slithub.AdminRenameServiceAccount).Delete(slithub.AdminDeleteServiceAccount)                                   // slithub: BR-IAM-05-029
			m.Get("/audit/verify", slithub.VerifyAuditChain)                                                                                                                                                            // slithub: 0012
			m.Get("/audit/events", slithub.ListAdminAuditEvents)                                                                                                                                                        // slithub: BR-GOV-02-018
			m.Get("/alerts", slithub.ListAlerts)                                                                                                                                                                        // slithub: NFR-026
			m.Combo("/sso_enforcement").Get(slithub.GetInstanceSSOEnforcement).Put(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, bind(api.SlithubSSOEnforcementOption{}), slithub.SetInstanceSSOEnforcement) // slithub: BR-IAM-03-007
			m.Combo("/ip_allowlist").Get(slithub.ListAdminIPAllow).Post(bind(api.SlithubIPAllowOption{}), slithub.AddAdminIPAllow)                                                                                      // slithub: BR-ORG-04-018
			m.Delete("/ip_allowlist/{id}", slithub.RemoveAdminIPAllow)                                                                                                                                                  // slithub: BR-ORG-04-018
			m.Post("/ip_allowlist/check", bind(api.SlithubIPAllowCheckOption{}), slithub.CheckAdminIPAllow)                                                                                                             // slithub: BR-ORG-04-018
			m.Combo("/sso_revocations", slithub.RefuseRestrictedCredential, slithub.RefuseTokenAsPassword).Get(slithub.AdminListSSORevocations).Post(bind(api.SlithubSSORevokeOption{}), slithub.AdminRevokeSSO)        // slithub: BR-IAM-06-029
			m.Combo("/roles").Get(slithub.AdminListRoles).Post(bind(api.SlithubCreateRoleOption{}), slithub.AdminCreateRole)                                                                                            // slithub: BR-IAM-04-013
			m.Combo("/roles/{id}").Patch(bind(api.SlithubEditRoleOption{}), slithub.AdminEditRole).Delete(slithub.AdminDeleteRole)                                                                                      // slithub: BR-IAM-04-013
			m.Get("/roles/{id}", slithub.AdminGetRole)                                                                                                                                                                  // slithub: BR-IAM-04-016
			m.Get("/roles/{id}/assignments", slithub.AdminListRoleAssignments)                                                                                                                                          // slithub: BR-IAM-04-016
			m.Delete("/roles/{id}/assignments/{assignment_id}", slithub.AdminDeleteRoleAssignment)                                                                                                                      // slithub: BR-IAM-04-016
			m.Combo("/roles/{role}/users/{username}").Put(slithub.AdminAssignInstanceRole).Delete(slithub.AdminUnassignInstanceRole)                                                                                    // slithub: BR-IAM-04-009
			m.Group("/limits", func() {                                                                                                                                                                                 // slithub: BR-PLANS-06-031
				m.Get("", slithub.ListInstanceLimits)                                                                            // slithub: BR-PLANS-06-031
				m.Get("/export", slithub.ExportLimits)                                                                           // slithub: BR-PLANS-06-031
				m.Post("/apply", slithub.ApplyLimits)                                                                            // slithub: BR-PLANS-06-031
				m.Combo("/{key}").Get(slithub.GetInstanceLimit).Put(slithub.SetInstanceLimit).Delete(slithub.UnsetInstanceLimit) // slithub: BR-PLANS-06-031
				m.Combo("/{key}/lock").Put(slithub.LockInstanceLimit).Delete(slithub.UnlockInstanceLimit)                        // slithub: BR-PLANS-06-031
			}) // slithub: BR-PLANS-06-031
			m.Group("/git_hooks", func() { // slithub: BR-ADMIN-03-011
				m.Get("", slithub.ListGitHooks)                                                                         // slithub: BR-ADMIN-03-011
				m.Combo("/{type}/{name}").Get(slithub.GetGitHook).Put(slithub.PutGitHook).Delete(slithub.DeleteGitHook) // slithub: BR-ADMIN-03-011
			}) // slithub: BR-ADMIN-03-011
			m.Get("/integrations/custom", slithub.ListCustomIntegrations) // slithub: BR-ADMIN-03-042
			m.Get("/ssh_host_keys", slithub.ListSSHHostKeys)              // slithub: BR-ADMIN-08-005
			m.Post("/ssh_host_keys/rotate", slithub.RotateSSHHostKeys)    // slithub: BR-ADMIN-08-005
			m.Group("/erasures", func() {                                 // slithub: NFR-020
				m.Combo("").Get(slithub.ListErasures).Post(bind(api.SlithubCreateErasureOption{}), slithub.CreateErasure) // slithub: NFR-020
				m.Get("/{id}", slithub.GetErasure)                                                                        // slithub: NFR-020
				m.Post("/{id}/cancel", slithub.CancelErasure)                                                             // slithub: NFR-020
			}) // slithub: NFR-020
			m.Get("/group_deletions", slithub.ListGroupDeletions)                                     // slithub: BR-ORG-01-028
			m.Get("/repo_deletions", slithub.ListRepoDeletions)                                       // slithub: BR-ORG-03-005
			m.Delete("/repo_deletions/{id}", slithub.PurgeRepo)                                       // slithub: BR-ORG-03-005
			m.Post("/groups/recreate", bind(api.SlithubRecreateGroupOption{}), slithub.RecreateGroup) // slithub: BR-ORG-01-030
			m.Group("/audit/streams", func() {                                                        // slithub: BR-GOV-02-021
				m.Combo("").Get(slithub.ListInstanceAuditStreams).Post(bind(api.SlithubCreateAuditStreamOption{}), slithub.CreateInstanceAuditStream)                                           // slithub: BR-GOV-02-021
				m.Combo("/{id}").Get(slithub.GetInstanceAuditStream).Patch(bind(api.SlithubEditAuditStreamOption{}), slithub.EditInstanceAuditStream).Delete(slithub.DeleteInstanceAuditStream) // slithub: BR-GOV-02-021
				m.Post("/{id}/rotate_secret", slithub.RotateInstanceAuditStreamSecret)                                                                                                          // slithub: BR-GOV-02-021
			}) // slithub: BR-GOV-02-021
			m.Group("/cron", func() {
				m.Get("", admin.ListCronTasks)
				m.Post("/{task}", admin.PostCronTask)
			})
			m.Get("/orgs", admin.GetAllOrgs)
			m.Put("/orgs/{org}/owners/{username}", slithub.AdminOrgOwnerContinuity) // slithub: BR-IAM-04-017
			m.Get("/packages", admin.ListPackages)
			m.Group("/users", func() {
				m.Get("", admin.SearchUsers)
				m.Post("", bind(api.CreateUserOption{}), admin.CreateUser)
				m.Group("/{username}", func() {
					m.Combo("").Patch(bind(api.EditUserOption{}), admin.EditUser).
						Delete(admin.DeleteUser)
					m.Group("/keys", func() {
						m.Post("", bind(api.CreateKeyOption{}), admin.CreatePublicKey)
						m.Delete("/{id}", admin.DeleteUserPublicKey)
					})
					m.Get("/orgs", org.ListUserOrgs)
					m.Post("/orgs", bind(api.CreateOrgOption{}), admin.CreateOrg)
					m.Post("/repos", bind(api.CreateRepoOption{}), admin.CreateRepo)
					m.Post("/rename", bind(api.RenameUserOption{}), admin.RenameUser)
					m.Get("/badges", admin.ListUserBadges)
					m.Post("/badges", bind(api.UserBadgeOption{}), admin.AddUserBadges)
					m.Delete("/badges", bind(api.UserBadgeOption{}), admin.DeleteUserBadges)
					m.Delete("/sessions", slithub.RevokeUserSessions)                                                                      // slithub: BR-IAM-01-028
					m.Post("/unlock", slithub.AdminUnlockUser)                                                                             // slithub: BR-IAM-01-018
					m.Post("/restore_access", slithub.AdminRestoreAccess)                                                                  // slithub: BR-IAM-01-018
					m.Post("/emails/release", bind(api.SlithubReleaseEmailOption{}), slithub.AdminReleaseEmail)                            // slithub: BR-IAM-01-018
					m.Get("/saml_identities", slithub.AdminListSamlIdentities)                                                             // slithub: BR-IAM-03-003
					m.Patch("/saml_identities/{source_id}", bind(api.SlithubEditSamlIdentityOption{}), slithub.AdminEditSamlIdentity)      // slithub: BR-IAM-03-003
					m.Combo("/class").Get(slithub.AdminGetUserClass).Put(bind(api.SlithubSetUserClassOption{}), slithub.AdminSetUserClass) // slithub: BR-IAM-04-026
					m.Combo("/lfs").Get(slithub.AdminGetUserLFS).Put(bind(api.SlithubUserLFSOption{}), slithub.AdminSetUserLFS)            // slithub: BR-REPO-07-002
				}, context.UserAssignmentAPI())
			})
			m.Group("/emails", func() {
				m.Get("", admin.GetAllEmails)
				m.Get("/search", admin.SearchEmail)
			})
			m.Group("/unadopted", func() {
				m.Get("", admin.ListUnadoptedRepositories)
				m.Post("/{username}/{reponame}", admin.AdoptRepository)
				m.Delete("/{username}/{reponame}", admin.DeleteUnadoptedRepository)
			})
			m.Group("/hooks", func() {
				m.Combo("").Get(admin.ListHooks).
					Post(bind(api.CreateHookOption{}), admin.CreateHook)
				m.Combo("/{id}").Get(admin.GetHook).
					Patch(bind(api.EditHookOption{}), admin.EditHook).
					Delete(admin.DeleteHook)
			})
			m.Group("/actions", func() {
				m.Group("/runners", func() {
					m.Get("", admin.ListRunners)
					m.Post("/registration-token", admin.CreateRegistrationToken)
					m.Get("/{runner_id}", admin.GetRunner)
					m.Delete("/{runner_id}", admin.DeleteRunner)
					m.Patch("/{runner_id}", bind(api.EditActionRunnerOption{}), admin.UpdateRunner)
					m.Post("", slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, bind(api.CreateSlithubRunnerOption{}), slithub.CreateRunner)                                                                                            // slithub: BR-IAM-05-016
					m.Combo("/{runner_id}/token").Post(slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RotateRunnerToken).Delete(slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.RevokeRunnerToken) // slithub: BR-IAM-05-016
				})
				m.Get("/runs", admin.ListWorkflowRuns)
				m.Get("/jobs", admin.ListWorkflowJobs)
			})
			m.Combo("/installations").Get(slithub.ListAdminInstallations).Post(reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, bind(api.CreateSlithubInstallationOption{}), slithub.InstallOnInstance) // slithub: BR-API-04-005
			m.Delete("/installations/{id}", slithub.RefuseRestrictedCredential, slithub.UninstallAdmin)                                                                                                                                             // slithub: BR-API-04-005
			m.Post("/installations/{id}/permissions/approve", reqBasicOrRevProxyAuth(), slithub.RefuseTokenAsPassword, slithub.RefuseRestrictedCredential, slithub.ApproveAdminPermissions)                                                         // slithub: BR-API-04-005
			m.Combo("/backup/settings").Get(slithub.GetBackupSettings).Put(bind(api.SlithubBackupSettingsOption{}), slithub.SetBackupSettings)                                                                                                      // slithub: BR-ADMIN-06-007
			m.Combo("/backup/runs").Get(slithub.ListBackupRuns).Post(slithub.StartBackupRun)                                                                                                                                                        // slithub: BR-ADMIN-06-010
			m.Get("/groups/transfers", slithub.AdminListGroupTransfers)                                                                                                                                                                             // slithub: BR-ORG-01-034
			m.Post("/groups/transfers/{id}/retry", slithub.AdminRetryGroupTransfer)                                                                                                                                                                 // slithub: BR-ORG-01-034
			m.Post("/groups/transfers/{id}/cancel", slithub.AdminCancelGroupTransfer)                                                                                                                                                               // slithub: BR-ORG-01-034
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryAdmin), reqToken(), reqSiteAdmin(), rejectPublicOnly(), slithub.RequireAdminTwoFactor) // slithub: NFR-015
		m.Group("/scim/v2", func() { // slithub: BR-IAM-03-015
			m.Get("/ServiceProviderConfig", slithub_scim.ServiceProviderConfig)                                                                               // slithub: BR-IAM-03-015
			m.Get("/ResourceTypes", slithub_scim.ResourceTypes)                                                                                               // slithub: BR-IAM-03-015
			m.Combo("/Users").Get(slithub_scim.ListUsers).Post(slithub_scim.CreateUser)                                                                       // slithub: BR-IAM-03-015
			m.Combo("/Users/{id}").Get(slithub_scim.GetUser).Put(slithub_scim.ReplaceUser).Patch(slithub_scim.PatchUser).Delete(slithub_scim.DeleteUser)      // slithub: BR-IAM-03-015
			m.Combo("/Groups").Get(slithub_scim.ListGroups).Post(slithub_scim.CreateGroup)                                                                    // slithub: BR-IAM-03-015
			m.Combo("/Groups/{id}").Get(slithub_scim.GetGroup).Put(slithub_scim.ReplaceGroup).Patch(slithub_scim.PatchGroup).Delete(slithub_scim.DeleteGroup) // slithub: BR-IAM-03-015
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryAdmin), reqToken(), reqSiteAdmin(), rejectPublicOnly(), slithub_scim.RequireTwoFactorOrSCIMToken, slithub_scim.RateLimit) // slithub: BR-IAM-03-015

		m.Group("/topics", func() {
			m.Get("/search", slithub.RequireExploreSignIn, repo.TopicSearch) // slithub: BR-SEARCH-05-003
		}, tokenRequiresScopes(auth_model.AccessTokenScopeCategoryRepository))
	}, sudo(), slithub.RefuseUntargetedRestrictedToken, slithub.RefuseUntargetedDelegation) // slithub: BR-IAM-05-003, BR-GOV-02-008

	return m
}
