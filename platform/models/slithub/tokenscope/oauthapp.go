// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/auth"
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
)

// ErrAppRestricted is matched by every *AppRestrictedError: an OAuth2 application the organisation has not approved
// (contract S42 section 4.2, BR-IAM-05-015).
var ErrAppRestricted = errors.New("token: rule oauth_restriction")

// AppRestrictedError refuses an unapproved OAuth2 application; Msg is the rule text.
type AppRestrictedError struct{ Msg string }

func (e *AppRestrictedError) Error() string        { return e.Msg }
func (e *AppRestrictedError) Is(target error) bool { return target == ErrAppRestricted }

// CanSeeRepo reports whether doer can see repository repoID (unit access or a public repository). It is set by
// services/slithub/oauthapproval, because this package cannot import models/perm/access; unset means no (D4, 404).
var CanSeeRepo func(ctx context.Context, doer *user_model.User, repoID int64) bool

// CredentialGrantID is the OAuth2 grant ID the request authenticated with (credential oauth2-grant:<id>), or 0.
func CredentialGrantID(data map[string]any) int64 {
	v, _ := data[middleware.ContextDataKeyAuthCredential].(string)
	if !strings.HasPrefix(v, oauth2GrantCredential) {
		return 0
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(v, oauth2GrantCredential), 10, 64)
	return id
}

// SetGrantCredential marks data as authenticated with OAuth2 grant id (the package JWT claim, A-172 S42 (5)).
func SetGrantCredential(data map[string]any, id int64) {
	data[middleware.ContextDataKeyAuthCredential] = oauth2GrantCredential + strconv.FormatInt(id, 10)
}

// OrgPath is the path of an organisation target: the organisation followed by its ancestors, parent first (Reading R4).
func OrgPath(orgID int64) []int64 {
	path := []int64{orgID}
	for _, id := range grouptree.Ancestors(orgID) {
		if id != 0 {
			path = append(path, id)
		}
	}
	return path
}

// Restricts reports whether organisation orgID itself stores oauth_apps.restricted on.
func Restricts(orgID int64) bool {
	v, _ := ownValue(registry.KeyOAuthAppsRestricted, orgScope(orgID)).(bool)
	return v
}

// RestrictingAncestor is the nearest ancestor of orgID that restricts, or 0.
func RestrictingAncestor(orgID int64) int64 {
	for _, id := range OrgPath(orgID)[1:] {
		if Restricts(id) {
			return id
		}
	}
	return 0
}

// appRule refuses an OAuth2 grant unless every restricting level r on the path of req.Owner is satisfied: r or an
// ancestor of r owns the application, or r approved it; a subgroup's own application does not pass an ancestor's
// restriction (Reading R4; contract X17 4.8 corrects Reading R2). Lookup errors fail closed (D3).
func appRule(ctx context.Context, req Request) error {
	if req.GrantID == 0 || req.Owner == nil || !req.Owner.IsOrganization() {
		return nil
	}
	path := OrgPath(req.Owner.ID)
	var restricting []int64
	for _, id := range path {
		if Restricts(id) {
			restricting = append(restricting, id)
		}
	}
	if len(restricting) == 0 {
		return nil
	}
	grant, err := auth.GetOAuth2GrantByID(ctx, req.GrantID)
	if err != nil || grant == nil {
		log.Error("tokenscope oauth2 grant %d: %v", req.GrantID, err)
		return errLookup
	}
	app, err := auth.GetOAuth2ApplicationByID(ctx, grant.ApplicationID)
	if err != nil {
		log.Error("tokenscope oauth2 application %d: %v", grant.ApplicationID, err)
		return errLookup
	}
	// a level is satisfied by ownership when it or one of its ancestors owns the application (X17 4.8, P12)
	unmet := slices.DeleteFunc(restricting, func(r int64) bool {
		return app.UID != 0 && (app.UID == r || slices.Contains(grouptree.Ancestors(r), app.UID))
	})
	if len(unmet) == 0 {
		return nil
	}
	ok, missing, err := slithub_oauthapproval_model.ApprovedAll(ctx, unmet, app.ID)
	if err != nil {
		log.Error("tokenscope oauth approvals %d: %v", app.ID, err)
		return errLookup
	}
	if ok {
		return nil
	}
	level, err := user_model.GetUserByID(ctx, missing)
	if err != nil {
		log.Error("tokenscope oauth level %d: %v", missing, err)
		return errLookup
	}
	return &AppRestrictedError{Msg: fmt.Sprintf("token: rule oauth_restriction: the OAuth application %s is not approved by organisation %s, request approval at /org/%s/oauth_access/request", app.Name, level.Name, level.Name)}
}

// AppRefusal applies the OAuth application rule alone, for the paths without Check (packages, GraphQL). public states
// that an anonymous caller could make the same read (BR-IAM-05-008 Rule 3); a write is never public.
func AppRefusal(ctx context.Context, data map[string]any, doer, owner *user_model.User, repoID int64, public bool) error {
	grant := CredentialGrantID(data)
	if grant == 0 || public {
		return nil
	}
	return appRule(ctx, Request{Doer: doer, Owner: owner, RepoID: repoID, GrantID: grant})
}
