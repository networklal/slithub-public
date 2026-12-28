// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oauthtoken holds the slithub rules of the OAuth 2.0 and OIDC provider (contract S20, BR-API-04-009,
// -011, -013, -014, -015, -028): the token record and cap, revocation by the client, application scope lists, the
// role claim and the registry refusal. services/oauth2_provider and services/auth import it, never the reverse.
package oauthtoken

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	org_model "gitea.dev/models/organization"
	slithub_grouprole "gitea.dev/models/slithub/grouprole"
	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/auth/httpauth"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionOAuthTokenRevoke  = audit_model.Define("oauth_token_revoke", "Revoked an OAuth token of application {application} for user {scope}.")
	ActionOAuthAppScopesSet = audit_model.Define("oauth_app_scopes_set", "Set the scopes of OAuth application {application}.")

	// ErrRegistryOAuth refuses an OAuth credential at a package or container registry (BR-API-04-014 #3).
	ErrRegistryOAuth = util.ErrorWrap(util.ErrPermissionDenied, "registry: rule oauth_token: OAuth tokens cannot access registries; use a personal access token")
)

// credentialOAuth2Grant is the credential kind services/auth records for an OAuth login (services/auth/credential.go).
const credentialOAuth2Grant = "oauth2-grant:"

// generalScopes mirrors oauth2_provider.GeneralScopesSupported, which this package cannot import.
var generalScopes = []string{"openid", "profile", "email", "groups"}

func isGeneral(s string) bool { return slices.Contains(generalScopes, s) }

func now() int64 { return int64(timeutil.TimeStampNow()) }

func appName(ctx context.Context, appID int64) string {
	app, err := auth_model.GetOAuth2ApplicationByID(ctx, appID)
	if err != nil {
		return strconv.FormatInt(appID, 10)
	}
	return app.Name
}

// Issue records one token pair of grant and returns its ID as the JWT jti. Beyond oauth.tokens_per_scope active
// records of the grant's user, application and scope, the oldest unused one (else the oldest) is revoked.
func Issue(ctx context.Context, grant *auth_model.OAuth2Grant) (string, error) {
	var id int64
	err := db.WithTx(ctx, func(ctx context.Context) error {
		t := now()
		if err := slithub_oauthtoken_model.DeleteExpired(ctx, grant.UserID, grant.ApplicationID, t); err != nil {
			return err
		}
		rec := &slithub_oauthtoken_model.Token{
			GrantID: grant.ID, UserID: grant.UserID, AppID: grant.ApplicationID, Scope: grant.Scope,
			CreatedUnix: t, ExpiresUnix: t + setting.OAuth2.RefreshTokenExpirationTime*60*60,
		}
		if err := slithub_oauthtoken_model.Insert(ctx, rec); err != nil {
			return err
		}
		id = rec.ID
		// shortcut: no row lock; two concurrent issues may leave the key one over the cap until its next issue
		active, err := slithub_oauthtoken_model.Active(ctx, grant.UserID, grant.ApplicationID, grant.Scope, t)
		if err != nil {
			return err
		}
		limit := int(registry.Int(registry.KeyOAuthTokensPerScope, registry.Scope{Kind: registry.ScopeInstance}))
		for len(active) > limit {
			// the record just issued is never the victim: it is unused by nature (contract S20 section 2, cap)
			idx := slices.IndexFunc(active, func(r *slithub_oauthtoken_model.Token) bool { return r.UsedUnix == 0 && r.ID != id })
			if idx < 0 {
				idx = slices.IndexFunc(active, func(r *slithub_oauthtoken_model.Token) bool { return r.ID != id })
			}
			victim := active[idx]
			active = slices.Delete(active, idx, idx+1)
			if err := slithub_oauthtoken_model.Revoke(ctx, victim.ID, slithub_oauthtoken_model.ReasonCap, t); err != nil {
				return err
			}
			if err := slithub_audit.RecordTxWith(ctx, nil, ActionOAuthTokenRevoke, audit.ScopeFromUserID(ctx, grant.UserID),
				map[string]any{"token_id": victim.ID, "app_id": victim.AppID, "scope": victim.Scope},
				map[string]any{"reason": slithub_oauthtoken_model.ReasonCap},
				map[string]any{"application": appName(ctx, victim.AppID)}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

// RevokeByClient revokes the token jti of grantID for the authenticated client app (RFC 7009): a grant of another
// client or an unknown token has no effect; a token without jti (issued before the slice) deletes its grant.
func RevokeByClient(ctx context.Context, app *auth_model.OAuth2Application, grantID int64, jti string) error {
	grant, err := auth_model.GetOAuth2GrantByID(ctx, grantID)
	if err != nil {
		return err
	}
	if grant == nil || grant.ApplicationID != app.ID {
		return nil
	}
	before := map[string]any{"app_id": app.ID, "client_id": app.ClientID, "scope": grant.Scope}
	fields := map[string]any{"application": app.Name}
	if jti == "" {
		return db.WithTx(ctx, func(ctx context.Context) error {
			if err := auth_model.RevokeOAuth2Grant(ctx, grant.ID, grant.UserID); err != nil {
				return err
			}
			before["grant_id"] = grant.ID
			return slithub_audit.RecordTxWith(ctx, nil, ActionOAuthTokenRevoke, audit.ScopeFromUserID(ctx, grant.UserID),
				before, map[string]any{"reason": "client_grant"}, fields)
		})
	}
	rec, err := slithub_oauthtoken_model.Get(ctx, jti)
	if err != nil {
		return err
	}
	if rec == nil || rec.GrantID != grant.ID || rec.RevokedUnix != 0 {
		return nil
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_oauthtoken_model.Revoke(ctx, rec.ID, slithub_oauthtoken_model.ReasonClient, now()); err != nil {
			return err
		}
		before["token_id"] = rec.ID
		return slithub_audit.RecordTxWith(ctx, nil, ActionOAuthTokenRevoke, audit.ScopeFromUserID(ctx, grant.UserID),
			before, map[string]any{"reason": slithub_oauthtoken_model.ReasonClient}, fields)
	})
}

// canManage: the owning user, an owner of the owning organisation, or a site administrator for an instance-wide app.
func canManage(ctx context.Context, doer *user_model.User, app *auth_model.OAuth2Application) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if app.UID == doer.ID {
		return true, nil
	}
	if app.UID == 0 {
		return doer.IsAdmin, nil
	}
	owner, err := user_model.GetUserByID(ctx, app.UID)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !owner.IsOrganization() {
		return false, nil
	}
	return slithub_grouprole.IsOwner(ctx, doer, app.UID)
}

// ManagedAsAdminOnly reports whether a site administrator may manage the application only as administrator (an
// instance-wide app, or an app of a user or organisation the doer does not own); the caller then applies the
// administrator two-factor guard. An unknown app reports false: the service answers 404.
func ManagedAsAdminOnly(ctx context.Context, doer *user_model.User, appID int64) (bool, error) {
	if doer == nil || !doer.IsAdmin {
		return false, nil
	}
	app, err := auth_model.GetOAuth2ApplicationByID(ctx, appID)
	if err != nil {
		if auth_model.IsErrOAuthApplicationNotFound(err) {
			return false, nil
		}
		return false, err
	}
	plain := *doer
	plain.IsAdmin = false
	ok, err := canManage(ctx, &plain, app)
	return !ok, err
}

func managedApp(ctx context.Context, doer *user_model.User, appID int64) (*auth_model.OAuth2Application, error) {
	app, err := auth_model.GetOAuth2ApplicationByID(ctx, appID)
	if err != nil {
		if auth_model.IsErrOAuthApplicationNotFound(err) {
			return nil, util.NewNotExistErrorf("oauth application not found")
		}
		return nil, err
	}
	ok, err := canManage(ctx, doer, app)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, util.NewNotExistErrorf("oauth application not found")
	}
	return app, nil
}

// GetAppScopes returns the scope list of an application the doer manages; empty means no restriction.
func GetAppScopes(ctx context.Context, doer *user_model.User, appID int64) ([]string, error) {
	if _, err := managedApp(ctx, doer, appID); err != nil {
		return nil, err
	}
	scopes, err := slithub_oauthtoken_model.GetAppScopes(ctx, appID)
	if scopes == nil {
		scopes = []string{}
	}
	return scopes, err
}

func validScope(s string) bool {
	if isGeneral(s) || s == string(auth_model.AccessTokenScopePublicOnly) {
		return true
	}
	_, err := auth_model.AccessTokenScope(s).Normalize()
	return err == nil
}

func isAPIScope(s string) bool {
	return !isGeneral(s) && s != string(auth_model.AccessTokenScopePublicOnly)
}

// SetAppScopes stores the scope list of an application the doer manages and returns it (sorted, deduplicated).
func SetAppScopes(ctx context.Context, doer *user_model.User, appID int64, scopes []string) ([]string, error) {
	app, err := managedApp(ctx, doer, appID)
	if err != nil {
		return nil, err
	}
	list := make([]string, 0, len(scopes))
	hasAPI := false
	for _, s := range scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !validScope(s) {
			return nil, util.ErrorWrap(util.ErrUnprocessableContent, "oauth: rule scope: unknown scope %s", s)
		}
		hasAPI = hasAPI || isAPIScope(s)
		list = append(list, s)
	}
	sort.Strings(list)
	list = slices.Compact(list)
	if len(list) > 0 && !hasAPI {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "oauth: rule api_scope: name at least one API scope, such as read:user")
	}
	scope := audit.ScopeSystem()
	if app.UID != 0 {
		scope = audit.ScopeFromUserID(ctx, app.UID)
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		old, err := slithub_oauthtoken_model.GetAppScopes(ctx, appID)
		if err != nil {
			return err
		}
		if err := slithub_oauthtoken_model.SetAppScopes(ctx, appID, list, doer.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionOAuthAppScopesSet, scope,
			map[string]any{"app_id": appID, "scopes": old}, map[string]any{"app_id": appID, "scopes": list},
			map[string]any{"application": app.Name})
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// AppScope checks an authorisation request's scope against the application's list. It returns the scope to grant,
// or the first requested element outside the list. No list: the request is unchanged.
func AppScope(ctx context.Context, appID int64, requested string) (effective, outside string, err error) {
	list, err := slithub_oauthtoken_model.GetAppScopes(ctx, appID)
	if err != nil || len(list) == 0 {
		return requested, "", err
	}
	var apiList []string
	for _, s := range list {
		if isAPIScope(s) {
			apiList = append(apiList, s)
		}
	}
	registered := auth_model.AccessTokenScope(strings.Join(apiList, ","))
	var granted []string
	namesAPI := false
	for e := range strings.SplitSeq(requested, " ") {
		if e == "" {
			continue
		}
		inside := false
		switch {
		case isGeneral(e) || e == string(auth_model.AccessTokenScopePublicOnly):
			inside = slices.Contains(list, e)
		default:
			if _, perr := auth_model.AccessTokenScope(e).Normalize(); perr == nil {
				inside, _ = registered.HasScope(auth_model.AccessTokenScope(e))
			}
			namesAPI = true
		}
		if !inside {
			return "", e, nil
		}
		granted = append(granted, e)
	}
	if !namesAPI {
		granted = append(granted, apiList...)
	}
	return strings.Join(granted, " "), "", nil
}

// CheckAppScope applies AppScope to an authorisation or consent request (X10-13): it answers the effective scope, or
// the rule text of the first requested element outside the application's list.
func CheckAppScope(ctx context.Context, appID int64, requested string) (effective, refusal string, err error) {
	effective, outside, err := AppScope(ctx, appID, requested)
	if err != nil || outside == "" {
		return effective, "", err
	}
	return "", "oauth: rule app_scope: scope " + outside + " is not registered for this application", nil
}

// SecretInQuery reports a token or introspection request that carries client_secret or code_verifier in the query
// string (X10-14, RFC 6749 section 2.3.1).
func SecretInQuery(req *http.Request) bool {
	q := req.URL.Query()
	return q.Has("client_secret") || q.Has("code_verifier")
}

// SecretInBodyAndHeader reports a token or revoke request that sends a Basic header and a body client_secret.
func SecretInBodyAndHeader(req *http.Request) bool {
	parsed, _ := httpauth.ParseAuthorizationHeader(req.Header.Get("Authorization"))
	return parsed.BasicAuth != nil && req.PostFormValue("client_secret") != ""
}

// IsOAuthCredential reports a request authenticated with an OAuth token (services/auth/credential.go).
func IsOAuthCredential(data map[string]any) bool {
	v, _ := data[middleware.ContextDataKeyAuthCredential].(string)
	return strings.HasPrefix(v, credentialOAuth2Grant)
}

// RolesForUser returns "<organisation>:owner|maintainer|member" for every organisation of the groups claim, sorted
// by organisation name; nil on a lookup error (no role is claimed).
func RolesForUser(ctx context.Context, user *user_model.User, onlyPublic bool) []string {
	orgs, err := db.Find[org_model.Organization](ctx, org_model.FindOrgOptions{
		UserID:            user.ID,
		IncludeVisibility: util.Iif(onlyPublic, api.VisibleTypePublic, api.VisibleTypePrivate),
	})
	if err != nil {
		log.Error("oauth roles: %v", err)
		return nil
	}
	sort.Slice(orgs, func(i, j int) bool { return orgs[i].Name < orgs[j].Name })
	var roles []string
	for _, org := range orgs {
		role := "member"
		if ok, err := slithub_grouprole.IsOwner(ctx, user, org.ID); err != nil {
			log.Error("oauth roles: %v", err)
			return nil
		} else if ok {
			role = "owner"
		} else if ok, err := slithub_grouprole.IsMaintainer(ctx, user, org.ID); err != nil {
			log.Error("oauth roles: %v", err)
			return nil
		} else if ok {
			role = "maintainer"
		}
		roles = append(roles, org.Name+":"+role)
	}
	return roles
}

// IntrospectScope is the scope introspection reports: the grant's scope, or "all" for a grant without one, which
// grants full API access (upstream GrantAdditionalScopes), so a client always reads a scope string (BR-API-04-013).
func IntrospectScope(grantScope string) string {
	if grantScope == "" {
		return string(auth_model.AccessTokenScopeAll)
	}
	return grantScope
}

// Catalogue lists every scope an application may request (BR-API-04-028).
func Catalogue() []string {
	out := append([]string{}, generalScopes...)
	out = append(out, string(auth_model.AccessTokenScopeAll), string(auth_model.AccessTokenScopePublicOnly))
	for _, c := range auth_model.GetAccessTokenCategories() {
		out = append(out, "read:"+c, "write:"+c)
	}
	return out
}
