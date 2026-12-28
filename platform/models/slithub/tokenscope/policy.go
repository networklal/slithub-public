// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"errors"
	"fmt"

	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// Token types of the policy (BR-IAM-05-008 Rule 1).
const (
	TypePersonal       = "personal"
	TypeFineGrained    = "fine_grained"
	TypeProject        = "project"
	TypeGroup          = "group"
	TypeServiceAccount = "service_account"
)

// ErrOutside refuses a target outside a token restriction (answered 404, R6).
var ErrOutside = errors.New("token: rule restriction: the target is outside the token restriction")

// ErrBlocked is matched by every *BlockedError (answered 401).
var ErrBlocked = errors.New("token: blocked")

// BlockedError refuses a token by policy; Msg is the rule text.
type BlockedError struct{ Msg string }

func (e *BlockedError) Error() string        { return e.Msg }
func (e *BlockedError) Is(target error) bool { return target == ErrBlocked }

func blocked(format string, args ...any) error {
	return &BlockedError{Msg: fmt.Sprintf(format, args...)}
}

var errLookup = &BlockedError{Msg: "token: rule lookup: the token policy could not be read"}

// anonymousOrgReads are the organisation routes whose GET carries no reqToken, membership or ownership guard
// (contract S26 section 4, BR-IAM-05-008 Rule 3). A route missing here is not exempt (fail closed).
var anonymousOrgReads = map[string]bool{
	"/api/v1/orgs/{org}":                                          true,
	"/api/v1/orgs/{org}/two_factor_requirement":                   true,
	"/api/v1/orgs/{org}/subgroups":                                true,
	"/api/v1/orgs/{org}/repos":                                    true,
	"/api/v1/orgs/{org}/public_members":                           true,
	"/api/v1/orgs/{org}/public_members/{username}":                true,
	"/api/v1/orgs/{org}/labels":                                   true,
	"/api/v1/orgs/{org}/activities/feeds":                         true,
	"/api/v1/orgs/{org}/projects":                                 true,
	"/api/v1/orgs/{org}/projects/{id}":                            true,
	"/api/v1/orgs/{org}/projects/{id}/columns":                    true,
	"/api/v1/orgs/{org}/projects/{id}/columns/{column_id}":        true,
	"/api/v1/orgs/{org}/projects/{id}/columns/{column_id}/issues": true,
	"/api/v1/orgs/{org}/deletion":                                 true,
}

// Request is one token-authenticated access to a target: a repository (RepoID > 0) of Owner, or the organisation Owner.
type Request struct {
	TokenID     int64
	Doer        *user_model.User // the token owner
	Owner       *user_model.User // the repository owner or the organisation target
	RepoID      int64
	RepoPrivate bool
	Read        bool   // GET or HEAD
	Route       string // chi route pattern, "" when unknown
	GrantID     int64  // OAuth2 grant of the request, 0 otherwise (contract S42 Reading R5)
}

func orgScope(id int64) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: id, OrgID: id}
}

// ownValue is the value stored at s itself, or nil when that level has no row.
func ownValue(key string, s registry.Scope) any {
	if c := registry.Resolve(key, s).Current; c != nil {
		return c.Value
	}
	return nil
}

// Effective is the policy of token type typ for a target in organisation orgID (0: a user owner, instance only): the
// first level from the top that does not defer decides; when every level defers, allowed (BR-IAM-05-008 Rules 1-2).
func Effective(typ string, orgID int64) string {
	key := "token_policy." + typ
	levels := []registry.Scope{{Kind: registry.ScopeInstance}}
	if orgID != 0 {
		anc := grouptree.Ancestors(orgID) // parent first
		for i := len(anc) - 1; i >= 0; i-- {
			levels = append(levels, orgScope(anc[i]))
		}
		levels = append(levels, orgScope(orgID))
	}
	for _, s := range levels {
		if v, _ := ownValue(key, s).(string); v != "" && v != registry.TokenPolicyLowerDecides {
			return v
		}
	}
	return registry.TokenPolicyAllowed
}

// tokenType classifies the token of owner; restricted tells whether it has a restriction row.
func tokenType(ctx context.Context, owner *user_model.User, restricted bool) (string, error) {
	if owner.IsTypeBot() {
		row, err := GetResourceToken(ctx, owner.ID)
		if err != nil {
			return "", err
		}
		if row != nil {
			return row.Kind, nil
		}
		return TypeServiceAccount, nil
	}
	if restricted {
		return TypeFineGrained, nil
	}
	return TypePersonal, nil
}

// TokenType classifies token tokenID of owner (BR-IAM-05-008 Rule 1).
func TokenType(ctx context.Context, owner *user_model.User, tokenID int64) (string, error) {
	r, err := GetRestriction(ctx, tokenID)
	if err != nil {
		return "", err
	}
	return tokenType(ctx, owner, r != nil)
}

// publicRead is a read an anonymous caller could make too (BR-IAM-05-008 Rule 3).
func publicRead(req Request) bool {
	if !req.Read || !req.Owner.Visibility.IsPublic() {
		return false
	}
	if req.RepoID != 0 {
		return !req.RepoPrivate
	}
	return anonymousOrgReads[req.Route]
}

// Check applies the restriction, the managed-user rule and the type policy to req (contract S26 section 4): nil,
// ErrOutside or a *BlockedError. Lookup errors fail closed.
func Check(ctx context.Context, req Request) error {
	r, err := GetRestriction(ctx, req.TokenID)
	if err != nil {
		log.Error("tokenscope restriction %d: %v", req.TokenID, err)
		return errLookup
	}
	if r != nil && !r.Allows(req.Owner.ID, req.RepoID, req.Read) {
		return ErrOutside
	}
	if err := ManagedError(ctx, req.Doer); err != nil {
		return err
	}
	internal := false                        // slithub: BR-REPO-01-029
	if req.RepoID != 0 && !req.RepoPrivate { // slithub: BR-REPO-01-029
		if internal, err = slithub_repovisibility_model.Stored(ctx, req.RepoID); err != nil { // slithub: BR-REPO-01-029
			log.Error("tokenscope repository visibility %d: %v", req.RepoID, err) // slithub: BR-REPO-01-029
			return errLookup                                                      // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	if !internal && publicRead(req) { // slithub: BR-REPO-01-029
		return nil
	}
	if err := appRule(ctx, req); err != nil { // BR-IAM-05-015
		return err
	}
	typ, err := tokenType(ctx, req.Doer, r != nil)
	if err != nil {
		log.Error("tokenscope type %d: %v", req.TokenID, err)
		return errLookup
	}
	var orgID int64
	name := "this instance"
	if req.Owner.IsOrganization() {
		orgID, name = req.Owner.ID, req.Owner.Name
	}
	if Effective(typ, orgID) == registry.TokenPolicyBlocked {
		return blocked("token: rule token_policy: %s access tokens are blocked for %s", typ, name)
	}
	return nil
}

// AboveOrg is the value decided for typ by a level above organisation orgID (the instance or an ancestor group),
// or "" when every higher level defers; the organisation settings page shows it (contract S26 section 4).
func AboveOrg(typ string, orgID int64) string {
	key := "token_policy." + typ
	levels := []registry.Scope{{Kind: registry.ScopeInstance}}
	anc := grouptree.Ancestors(orgID)
	for i := len(anc) - 1; i >= 0; i-- {
		levels = append(levels, orgScope(anc[i]))
	}
	for _, s := range levels {
		if v, _ := ownValue(key, s).(string); v != "" && v != registry.TokenPolicyLowerDecides {
			return v
		}
	}
	return ""
}

// OwnValue is the value stored for key at the instance (orgID 0) or at organisation orgID itself, or nil.
func OwnValue(key string, orgID int64) any {
	if orgID == 0 {
		return ownValue(key, registry.Scope{Kind: registry.ScopeInstance})
	}
	return ownValue(key, orgScope(orgID))
}
