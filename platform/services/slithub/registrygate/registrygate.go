// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package registrygate holds the per-package rule of project deploy tokens on the registries (contract S43b,
// BR-IAM-05-020, rulings P2, P22): a project token serves the generic package registry and the container registry
// only, on packages linked to its repository. A group token and every other doer pass unchanged.
package registrygate

import (
	"net/http"
	"strings"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/context"

	"xorm.io/builder"
)

// refusal is the message of a project token outside its packages.
const refusal = "deploy token: rule project_token_reach: a project deploy token serves only packages linked to its repository in the generic and container registries"

// projectKey returns the key ID when the doer is a project deploy token (a deploy key user whose key has a repository).
func projectKey(ctx *context.Context) (int64, bool) {
	keyID, ok := user_model.GetDeployKeyUserDeployKeyID(ctx.Doer)
	if !ok {
		return 0, false
	}
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": keyID, "key_type": deploykey_model.KeyTypeToken})
	if err != nil {
		log.Error("registrygate key %d: %v", keyID, err)
		return keyID, true // fail closed: treated as a project token, refused below unless a lookup passes
	}
	return keyID, has && key.RepoID != 0
}

// canWrite reports whether the request's token scope holds the package write scope of its registry.
func canWrite(ctx *context.Context) bool {
	scope, _ := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
	ok, err := scope.HasScope(auth_model.AccessTokenScopeWritePackage)
	return err == nil && ok
}

// packageFormat is the format segment after /api/packages/{username}/ of path, "" when there is none.
func packageFormat(path string) string {
	_, rest, ok := strings.Cut(path, "/api/packages/")
	if !ok {
		return ""
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// PackageGate runs on the /api/packages/{username} group after PackageAssignment: a project token is refused (401)
// on every format but generic, and on a generic package that is not linked to its repository.
func PackageGate(ctx *context.Context) {
	keyID, ok := projectKey(ctx)
	if !ok || ctx.Package == nil || ctx.Package.Owner == nil {
		return
	}
	if packageFormat(ctx.Req.URL.Path) != string(packages_model.TypeGeneric) {
		ctx.HTTPError(http.StatusUnauthorized, refusal)
		return
	}
	name := ctx.PathParam("packagename")
	if name == "" {
		ctx.HTTPError(http.StatusUnauthorized, refusal)
		return
	}
	allowed, err := deploytoken_model.ProjectPackageAllowed(ctx, keyID, ctx.Package.Owner.ID, packages_model.TypeGeneric, name, canWrite(ctx))
	if err != nil {
		ctx.HTTPError(http.StatusInternalServerError, "registrygate")
		return
	}
	if !allowed {
		ctx.HTTPError(http.StatusUnauthorized, refusal)
	}
}

// containerRefuse writes the OCI error of a refused project token (401, code UNAUTHORIZED).
func containerRefuse(ctx *context.Context) {
	ctx.Resp.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	ctx.JSON(http.StatusUnauthorized, map[string]any{"errors": []map[string]string{{"code": "UNAUTHORIZED", "message": refusal}}})
}

// ImageGate runs beside container.VerifyImageName on each image route of /v2: a project token is refused (401) on an
// image that is not linked to its repository; a new name passes only with the write scope. A blob mount by any deploy
// token also needs read on the owner of its from image (ruling P24: none outside the reach, also on public or limited
// owners), and for a project token the read rule on the from image.
func ImageGate(ctx *context.Context) {
	keyID, isKey := user_model.GetDeployKeyUserDeployKeyID(ctx.Doer)
	if !isKey || ctx.Package == nil || ctx.Package.Owner == nil {
		return
	}
	allowed, err := true, error(nil)
	if _, project := projectKey(ctx); project {
		allowed, err = deploytoken_model.ProjectPackageAllowed(ctx, keyID, ctx.Package.Owner.ID, packages_model.TypeContainer, ctx.PathParam("image"), canWrite(ctx))
	}
	// A mount without from is refused too: upstream then searches the digest across every owner (fromAllowed: no slash).
	if err == nil && allowed && ctx.Req.Method == http.MethodPost && ctx.FormTrim("mount") != "" {
		allowed, err = fromAllowed(ctx, keyID, ctx.FormTrim("from"))
	}
	if err != nil {
		log.Error("registrygate image of key %d: %v", keyID, err)
		allowed = false
	}
	if !allowed {
		containerRefuse(ctx)
	}
}

// fromAllowed runs the reach rule and the read rule on the "owner/image" of a blob mount: the token must hold read
// on the from owner (RegistryMode), and a project token must also pass the per-package rule there.
func fromAllowed(ctx *context.Context, keyID int64, from string) (bool, error) {
	ownerName, image, ok := strings.Cut(from, "/")
	if !ok {
		return false, nil
	}
	owner, err := user_model.GetUserByName(ctx, ownerName)
	if user_model.IsErrUserNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	mode, err := deploytoken_model.RegistryMode(ctx, keyID, owner.ID)
	if err != nil || mode < perm.AccessModeRead {
		return false, err
	}
	return deploytoken_model.ProjectPackageAllowed(ctx, keyID, owner.ID, packages_model.TypeContainer, image, false)
}
