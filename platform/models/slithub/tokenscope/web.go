// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/web/middleware"
)

const (
	accessTokenCredential = "access-token:"
	oauth2GrantCredential = "oauth2-grant:"
)

// RepoRefusal applies Check to a request that authenticated with an access token (the request credential in data) on
// repository repoID of ownerID: 0 when the request did not use an access token or Check allows it, http.StatusNotFound outside a restriction,
// http.StatusUnauthorized with the rule message when a policy blocks the token. The web repository assignment and the
// LFS server call it (BR-IAM-05-003 #2: the token is refused everywhere outside its restriction).
// It takes IDs, not a *repo_model.Repository: models/repo imports a package that imports this one.
func RepoRefusal(ctx context.Context, data map[string]any, doer *user_model.User, ownerID, repoID int64, private, read bool) (int, string) {
	id, checked := CheckedCredential(data)
	if doer == nil || repoID == 0 || !checked {
		return 0, ""
	}
	owner, err := user_model.GetUserByID(ctx, ownerID)
	if err != nil {
		log.Error("tokenscope repo owner %d: %v", ownerID, err)
		return http.StatusUnauthorized, errLookup.Error()
	}
	err = Check(ctx, Request{TokenID: id, Doer: doer, Owner: owner, RepoID: repoID, RepoPrivate: private, Read: read, GrantID: CredentialGrantID(data)})
	switch {
	case err == nil:
		return 0, ""
	case errors.Is(err, ErrOutside):
		return http.StatusNotFound, http.StatusText(http.StatusNotFound)
	case errors.Is(err, ErrAppRestricted): // contract S42 Reading R3: the rule text only to a caller who can see the repository
		public := false // slithub: BR-REPO-01-029
		if !private {   // an internal repository is named only to who can see it // slithub: BR-REPO-01-029
			internal, err := slithub_repovisibility_model.Stored(ctx, repoID) // slithub: BR-REPO-01-029
			public = err == nil && !internal                                  // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
		if public || (CanSeeRepo != nil && CanSeeRepo(ctx, doer, repoID)) { // slithub: BR-REPO-01-029
			return http.StatusForbidden, err.Error()
		}
		return http.StatusNotFound, http.StatusText(http.StatusNotFound)
	default:
		return http.StatusUnauthorized, err.Error()
	}
}

// CredentialTokenID is the access token ID the request authenticated with (the request credential in data, set for the
// Basic password, the bearer token, the token header and the token query), or 0 (contract X11a section 4.3).
func CredentialTokenID(data map[string]any) int64 {
	v, _ := data[middleware.ContextDataKeyAuthCredential].(string)
	if !strings.HasPrefix(v, accessTokenCredential) {
		return 0
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(v, accessTokenCredential), 10, 64)
	return id
}

// CheckedCredential classifies the request credential for the token checks (adv[7], SEC-S26b): (id, true) for an
// access token, (0, true) for an OAuth2 grant (checked as an access token without a restriction row: type policy,
// public-read exemption, managed-user rule), (0, false) otherwise.
func CheckedCredential(data map[string]any) (tokenID int64, checked bool) {
	v, _ := data[middleware.ContextDataKeyAuthCredential].(string)
	if strings.HasPrefix(v, oauth2GrantCredential) {
		return 0, true
	}
	if id := CredentialTokenID(data); id != 0 {
		return id, true
	}
	return 0, false
}

// restrictionOf is the restriction row of the request's access token: nil without an access-token credential or
// without a row; ok false (logged) when the lookup failed.
func restrictionOf(ctx context.Context, data map[string]any) (r *Restriction, ok bool) {
	id := CredentialTokenID(data)
	if id == 0 {
		return nil, true
	}
	r, err := GetRestriction(ctx, id)
	if err != nil {
		log.Error("tokenscope restriction %d: %v", id, err)
		return nil, false
	}
	return r, true
}

// RestrictedCredential reports whether the request authenticated with an access token that has a restriction row
// (fine-grained, project, group); a failed lookup counts as restricted (fail closed, BR-IAM-05-003).
func RestrictedCredential(ctx context.Context, data map[string]any) bool {
	r, ok := restrictionOf(ctx, data)
	return !ok || r != nil
}

// OwnerOutside reports whether the request's access token is restricted and its restriction does not admit ownerID
// for a read or a write (A-131 D-79); a failed lookup counts as outside (fail closed, BR-IAM-05-003).
func OwnerOutside(ctx context.Context, data map[string]any, ownerID int64, read bool) bool {
	r, ok := restrictionOf(ctx, data)
	if !ok {
		return true
	}
	return r != nil && !r.Allows(ownerID, 0, read)
}
