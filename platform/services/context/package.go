// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context

import (
	"errors"
	"fmt"
	"net/http"
	"strings" // slithub: BR-ORG-04-018

	auth_model "gitea.dev/models/auth" // slithub: BR-ORG-04-018
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log" // slithub: BR-ORG-04-018
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"

	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken" // slithub: BR-IAM-05-020
	slithub_role_model "gitea.dev/models/slithub/role"               // slithub: BR-IAM-04-001
	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"   // slithub: BR-IAM-05-003
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval" // slithub: BR-IAM-05-015
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"       // slithub: BR-IAM-03-008
)

// Package contains owner, access mode and optional the package descriptor
type Package struct {
	Owner      *user_model.User
	AccessMode perm.AccessMode
	Descriptor *packages_model.PackageDescriptor
}

type packageAssignmentCtx struct {
	*Base
	Doer        *user_model.User
	ContextUser *user_model.User
}

// PackageAssignment returns a middleware to handle Context.Package assignment
func PackageAssignment() func(ctx *Context) {
	return func(ctx *Context) {
		errorFn := func(status int, msg string) {
			err := fmt.Errorf("%s", msg)
			if status == http.StatusNotFound {
				ctx.NotFound(err)
			} else if status == http.StatusForbidden { // slithub: BR-IAM-03-008
				ctx.HTTPError(status, msg) // slithub: BR-IAM-03-008
			} else {
				ctx.ServerError("PackageAssignment", err)
			}
		}
		paCtx := &packageAssignmentCtx{Base: ctx.Base, Doer: ctx.Doer, ContextUser: ctx.ContextUser}
		ctx.Package = packageAssignment(paCtx, errorFn)
	}
}

// PackageAssignmentAPI returns a middleware to handle Context.Package assignment
func PackageAssignmentAPI() func(ctx *APIContext) {
	return func(ctx *APIContext) {
		paCtx := &packageAssignmentCtx{Base: ctx.Base, Doer: ctx.Doer, ContextUser: ctx.ContextUser}
		ctx.Package = packageAssignment(paCtx, ctx.APIError)
	}
}

func packageAssignment(ctx *packageAssignmentCtx, errCb func(int, string)) *Package {
	pkgOwner := ctx.ContextUser
	if pkgOwner.ID == 0 { // no sign-in, the owner was not looked up // slithub: BR-ADMIN-08-010
		return &Package{Owner: pkgOwner} // slithub: BR-ADMIN-08-010
	} // slithub: BR-ADMIN-08-010
	if slithub_tokenscope_model.OwnerOutside(ctx, ctx.Data, pkgOwner.ID, ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead) { // slithub: BR-IAM-05-003
		errCb(http.StatusNotFound, "token: rule restriction: the package owner is outside the token restriction") // slithub: BR-IAM-05-003
		return &Package{Owner: pkgOwner}                                                                          // slithub: BR-IAM-05-003
	} // slithub: BR-IAM-05-003
	if r := slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: pkgOwner.ID}); r != nil { // slithub: BR-IAM-03-008
		if r.IP { // slithub: BR-ORG-04-018: name the owner only to a caller who may know it
			if disclosed, err := PackageReadDisclosed(ctx.Base, pkgOwner, ctx.Doer); err != nil || !disclosed { // slithub: BR-ORG-04-018
				if err != nil { // slithub: BR-ORG-04-018
					log.Error("slithub ipallow: package disclosure of owner %d: %v", pkgOwner.ID, err) // slithub: BR-ORG-04-018
				} // slithub: BR-ORG-04-018
				if _, isKey := user_model.GetDeployKeyUserDeployKeyID(ctx.Doer); !isKey { // slithub: BR-ORG-04-018
					errCb(http.StatusNotFound, user_model.ErrUserRedirectNotExist{Name: strings.ToLower(ctx.PathParam("username"))}.Error()) // slithub: BR-ORG-04-018
				} // slithub: BR-ORG-04-018
				return &Package{Owner: pkgOwner} // slithub: BR-ORG-04-018: a deploy token gets no access mode
			} // slithub: BR-ORG-04-018
		} // slithub: BR-ORG-04-018
		errCb(r.Code, r.Message)         // slithub: BR-IAM-03-008
		return &Package{Owner: pkgOwner} // slithub: BR-IAM-03-008
	} // slithub: BR-IAM-03-008
	if code, msg := slithub_oauthapproval.PackageRefusal(ctx, ctx.Data, ctx.Doer, pkgOwner, ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead); code != 0 { // slithub: BR-IAM-05-015
		errCb(code, msg)                 // slithub: BR-IAM-05-015
		return &Package{Owner: pkgOwner} // slithub: BR-IAM-05-015
	} // slithub: BR-IAM-05-015
	accessMode, err := determineAccessMode(ctx.Base, pkgOwner, ctx.Doer)
	if err != nil {
		errCb(http.StatusInternalServerError, fmt.Sprintf("determineAccessMode: %v", err))
		return nil
	}

	pkg := &Package{
		Owner:      pkgOwner,
		AccessMode: accessMode,
	}
	packageType := ctx.PathParam("type")
	name := ctx.PathParam("name")
	if packageType == "" || name == "" {
		return pkg
	}

	version := ctx.PathParam("version")
	if version != "" {
		pv, err := packages_model.GetVersionByNameAndVersion(ctx, pkg.Owner.ID, packages_model.Type(packageType), name, version)
		if err != nil {
			if errors.Is(err, packages_model.ErrPackageNotExist) {
				errCb(http.StatusNotFound, fmt.Sprintf("GetVersionByNameAndVersion: %v", err))
			} else {
				errCb(http.StatusInternalServerError, fmt.Sprintf("GetVersionByNameAndVersion: %v", err))
			}
			return pkg
		}

		pkg.Descriptor, err = packages_model.GetPackageDescriptor(ctx, pv)
		if err != nil {
			errCb(http.StatusInternalServerError, fmt.Sprintf("GetPackageDescriptor: %v", err))
			return pkg
		}
	} else {
		p, err := packages_model.GetPackageByName(ctx, pkg.Owner.ID, packages_model.Type(packageType), name)
		if err != nil {
			if errors.Is(err, packages_model.ErrPackageNotExist) {
				errCb(http.StatusNotFound, fmt.Sprintf("GetPackageByName: %v", err))
			} else {
				errCb(http.StatusInternalServerError, fmt.Sprintf("GetPackageByName: %v", err))
			}
			return pkg
		}

		pkg.Descriptor = &packages_model.PackageDescriptor{
			Package: p,
			Owner:   pkg.Owner,
		}
	}

	return pkg
}

// PackageReadDisclosed reports whether doer with the credential of this request may know and read owner: package
// read or site administrator, a public-only token only for a public owner, and no 404 of the OAuth application rule.
// It only decides what may be said and opens no access (contract S47 4.12).
func PackageReadDisclosed(ctx *Base, owner, doer *user_model.User) (bool, error) { // slithub: BR-ORG-04-018
	mode, err := determineAccessMode(ctx, owner, doer)
	if err != nil {
		return false, err
	}
	if mode < perm.AccessModeRead && (doer == nil || !doer.IsAdmin) {
		return false, nil
	}
	if raw, has := ctx.Data["ApiTokenScope"]; has && !owner.Visibility.IsPublic() {
		scope, ok := raw.(auth_model.AccessTokenScope)
		if !ok {
			return false, nil
		}
		if publicOnly, err := scope.PublicOnly(); err != nil || publicOnly {
			return false, nil //nolint:nilerr // a scope that cannot be read counts as public-only
		}
	}
	switch code, msg := slithub_oauthapproval.PackageRefusal(ctx, ctx.Data, doer, owner, true); code {
	case http.StatusNotFound:
		return false, nil
	case http.StatusInternalServerError:
		return false, errors.New(msg)
	}
	return true, nil
}

func determineAccessMode(ctx *Base, pkgOwner, doer *user_model.User) (perm.AccessMode, error) {
	if keyID, ok := user_model.GetDeployKeyUserDeployKeyID(doer); ok { // slithub: BR-IAM-05-020
		return slithub_deploytoken_model.RegistryMode(ctx, keyID, pkgOwner.ID) // slithub: BR-IAM-05-020
	} // slithub: BR-IAM-05-020
	if setting.Service.RequireSignInViewStrict && (doer == nil || doer.IsGhost()) {
		return perm.AccessModeNone, nil
	}

	if doer != nil && !doer.IsGhost() && (!doer.IsActive || doer.ProhibitLogin) {
		return perm.AccessModeNone, nil
	}

	// TODO: ActionUser permission check
	accessMode := perm.AccessModeNone
	if pkgOwner.IsOrganization() {
		org := organization.OrgFromUser(pkgOwner)

		if doer != nil && !doer.IsGhost() {
			// 1. If user is logged in, check all team packages permissions
			var err error
			accessMode, err = org.GetOrgUserMaxAuthorizeLevel(ctx, doer.ID)
			if err != nil {
				return accessMode, err
			}
			// If access mode is less than write check every team for more permissions
			// The minimum possible access mode is read for org members
			if accessMode < perm.AccessModeWrite {
				teams, err := organization.GetUserOrgTeams(ctx, org.ID, doer.ID)
				if err != nil {
					return accessMode, err
				}
				for _, t := range teams {
					perm := t.UnitAccessMode(ctx, unit.TypePackages)
					if accessMode < perm {
						accessMode = perm
					}
				}
			}
			m, err := slithub_role_model.PackageMode(ctx, org.ID, doer.ID) // slithub: BR-IAM-04-001
			if err != nil {                                                // slithub: BR-IAM-04-001
				return accessMode, err // slithub: BR-IAM-04-001
			} // slithub: BR-IAM-04-001
			accessMode = max(accessMode, m) // slithub: BR-IAM-04-001
		}
		if accessMode == perm.AccessModeNone && organization.HasOrgOrUserVisible(ctx, pkgOwner, doer) {
			// 2. If user is unauthorized or no org member, check if org is visible
			accessMode = perm.AccessModeRead
		}
	} else {
		if doer != nil && !doer.IsGhost() {
			// 1. Check if user is package owner
			if doer.ID == pkgOwner.ID {
				accessMode = perm.AccessModeOwner
			} else if pkgOwner.Visibility.IsPublic() || (pkgOwner.Visibility.IsLimited() && !doer.IsRestricted) { // 2. Check if package owner is visible to the doer
				accessMode = perm.AccessModeRead
			}
		} else if pkgOwner.Visibility.IsPublic() { // 3. Check if package owner is public
			accessMode = perm.AccessModeRead
		}
	}

	return accessMode, nil
}

// PackageContexter initializes a package context for a request.
func PackageContexter() func(next http.Handler) http.Handler {
	renderer := templates.PageRenderer()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
			base := NewBaseContext(resp, req)
			// FIXME: web Context is still needed when rendering 500 page in a package handler
			// It should be refactored to use new error handling mechanisms
			ctx := NewWebContext(base, renderer, nil)
			next.ServeHTTP(ctx.Resp, ctx.Req)
		})
	}
}
