// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package token

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role" // slithub: BR-IAM-04-001
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionTokenRestrict       = audit_model.Define("token_restrict", "Restricted access token {token} of user {scope}.")
	ActionResourceTokenCreate = audit_model.Define("resource_token_create", "Created {kind} access token {token} with bot {account}.")
	ActionResourceTokenDrop   = audit_model.Define("resource_token_drop", "Dropped {kind} access token bot {account}: its target was deleted.")
)

// Resource-type scopes of a restricted token (contract S26 section 2): Contents, Issues, Packages.
var resourceCategories = []string{"repository", "issue", "package"}

// ResourceCategories returns the upstream scope categories that the resource-type table replaces.
func ResourceCategories() []string { return slices.Clone(resourceCategories) }

// CheckGrant refuses an explicit admin scope for an owner who is not a site administrator and any token of a user
// whose managing level disabled tokens (BR-IAM-05-003 #4, BR-IAM-05-008). names are the raw names the caller sent.
func CheckGrant(ctx context.Context, owner *user_model.User, names []string) error {
	if owner == nil {
		return util.ErrPermissionDenied
	}
	if !owner.IsAdmin {
		for _, n := range names {
			for part := range strings.SplitSeq(n, ",") {
				if p := strings.TrimSpace(part); p == string(auth_model.AccessTokenScopeReadAdmin) || p == string(auth_model.AccessTokenScopeWriteAdmin) {
					return util.ErrorWrap(util.ErrPermissionDenied, "scopes: rule held: %s exceeds the permissions of user %s", p, owner.Name)
				}
			}
		}
	}
	if err := tokenscope.ManagedError(ctx, owner); err != nil {
		return util.ErrorWrap(util.ErrPermissionDenied, "%s", err.Error())
	}
	return nil
}

// ChoiceGroup is one owner of the repository picker with its repositories.
type ChoiceGroup struct {
	Owner *user_model.User
	Repos []*repo_model.Repository
}

// Choices feed the restriction fields of the token form.
type Choices struct {
	Owners []*user_model.User
	Groups []ChoiceGroup
}

func tokenOwners(ctx context.Context, owner *user_model.User) ([]*user_model.User, error) {
	orgs, err := db.Find[organization.Organization](ctx, organization.FindOrgOptions{UserID: owner.ID, IncludeVisibility: api.VisibleTypePrivate})
	if err != nil {
		return nil, err
	}
	out := []*user_model.User{owner}
	for _, o := range orgs {
		out = append(out, o.AsUser())
	}
	return out, nil
}

// RestrictionChoices lists the owners a token of owner may be limited to and their repositories, at most
// token.restriction_repos in all, newest update first (contract S26 section 2, web repository picker).
func RestrictionChoices(ctx context.Context, owner *user_model.User) *Choices {
	c := &Choices{}
	if owner == nil || owner.IsTypeBot() {
		return c
	}
	owners, err := tokenOwners(ctx, owner)
	if err != nil {
		return c
	}
	c.Owners = owners
	left := int(registry.Int(registry.KeyTokenRestrictionRepos, registry.Scope{Kind: registry.ScopeInstance}))
	for _, o := range owners {
		if left <= 0 {
			break
		}
		repos, _, err := repo_model.SearchRepository(ctx, repo_model.SearchRepoOptions{
			ListOptions: db.ListOptions{Page: 1, PageSize: left}, Actor: owner, OwnerID: o.ID, Private: true,
			Collaborate: optional.Some(false), OrderBy: "updated_unix DESC",
		})
		if err != nil || len(repos) == 0 {
			continue
		}
		left -= len(repos)
		c.Groups = append(c.Groups, ChoiceGroup{Owner: o, Repos: repos})
	}
	return c
}

func unprocessable(format string, args ...any) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, format, args...)
}

// errRepoSelection is the one refusal of a repository selection (X13-08, A-143): a missing, foreign or unreadable
// repository answers the same text, which names no repository, so the refusal is no name probe.
func errRepoSelection(target, owner *user_model.User) error {
	return unprocessable("repositories: rule one_owner: every selected repository must exist, belong to %s and be readable by %s", target.Name, owner.Name)
}

// CheckRepoCount refuses more selected repositories than token.restriction_repos (read at each call), before any
// lookup (X11-18).
func CheckRepoCount(n int) error {
	if limit := registry.Int(registry.KeyTokenRestrictionRepos, registry.Scope{Kind: registry.ScopeInstance}); int64(n) > limit {
		return unprocessable("repositories: rule max: at most %d repositories (%s)", limit, registry.KeyTokenRestrictionRepos)
	}
	return nil
}

// checkAdminScope refuses a token scope holding an admin scope; it runs before any lookup (A-131 D-80, X12-05).
func checkAdminScope(scope auth_model.AccessTokenScope) error {
	admin, err := scope.HasScope(auth_model.AccessTokenScopeReadAdmin)
	if err != nil {
		return unprocessable("scopes: rule valid: %v", err)
	}
	if admin {
		return unprocessable("scopes: rule restricted_admin: a restricted token cannot hold an admin scope")
	}
	return nil
}

// ownerTarget answers the owner of ownerID among the token owner and the organisations it belongs to; name is the
// typed name the refusal shows, and an owner given by ID only gets one fixed text without a name (D-5, X15-23). It runs before any repository lookup, so a non-member learns no
// repository name (X12-06).
func ownerTarget(ctx context.Context, owner *user_model.User, ownerID int64, name string) (*user_model.User, error) {
	owners, err := tokenOwners(ctx, owner)
	if err != nil {
		return nil, err
	}
	for _, o := range owners {
		if o.ID == ownerID {
			return o, nil
		}
	}
	if name == "" { // X15-23 (b): an owner given by ID gets one text that names no account
		return nil, unprocessable("owner: rule member: the owner is neither the token owner nor an organisation the owner belongs to")
	}
	return nil, unprocessable("owner: rule member: %s is neither the token owner nor an organisation the owner belongs to", name)
}

// ValidateRestriction checks r for a token of owner with scope (contract S26 section 4); a token that holds an
// admin scope cannot be restricted (A-131 D-80).
func ValidateRestriction(ctx context.Context, owner *user_model.User, r *tokenscope.Restriction, scope auth_model.AccessTokenScope) error {
	if err := checkAdminScope(scope); err != nil {
		return err
	}
	target, err := ownerTarget(ctx, owner, r.OwnerID, "")
	if err != nil {
		return err
	}
	if err := CheckRepoCount(len(r.RepoIDs)); err != nil {
		return err
	}
	for _, id := range r.RepoIDs {
		repo, err := repo_model.GetRepositoryByID(ctx, id)
		if err != nil {
			if repo_model.IsErrRepoNotExist(err) {
				return errRepoSelection(target, owner)
			}
			return err
		}
		if repo.OwnerID != target.ID {
			return errRepoSelection(target, owner)
		}
		p, err := access_model.GetDoerRepoPermission(ctx, repo, owner)
		if err != nil {
			return err
		}
		if !p.HasAnyUnitAccess() {
			return errRepoSelection(target, owner)
		}
	}
	return nil
}

// SetRestrictionOptions is the REST body of a restriction change.
type SetRestrictionOptions struct {
	Owner        string
	Repositories []string
}

// SetRestriction sets or replaces the restriction of token tokenID of owner (BR-IAM-05-003, REST).
func SetRestriction(ctx context.Context, doer, owner *user_model.User, tokenID int64, opts SetRestrictionOptions) (*tokenscope.Restriction, error) {
	if !mayManageToken(doer, owner.ID) {
		return nil, util.ErrPermissionDenied
	}
	t, err := auth_model.GetAccessTokenByID(ctx, tokenID, owner.ID)
	if err != nil {
		return nil, err
	}
	if err := checkAdminScope(t.Scope); err != nil {
		return nil, err
	}
	s, err := state(ctx, t.ID)
	if err != nil {
		return nil, err
	}
	if s.RevokedUnix > 0 {
		return nil, unprocessable("restriction: rule revoked: a revoked token cannot be restricted")
	}
	if strings.TrimSpace(opts.Owner) == "" {
		return nil, unprocessable("restriction: rule empty: name an owner")
	}
	target, err := user_model.GetUserByName(ctx, opts.Owner)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return nil, unprocessable("owner: rule member: %s is neither the token owner nor an organisation the owner belongs to", opts.Owner)
		}
		return nil, err
	}
	if _, err := ownerTarget(ctx, owner, target.ID, opts.Owner); err != nil {
		return nil, err
	}
	if err := CheckRepoCount(len(opts.Repositories)); err != nil {
		return nil, err
	}
	r := &tokenscope.Restriction{TokenID: t.ID, OwnerID: target.ID, CreatedBy: doer.ID}
	for _, name := range opts.Repositories {
		name = strings.TrimSpace(name)
		if i := strings.LastIndex(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		repo, err := repo_model.GetRepositoryByName(ctx, target.ID, name)
		if err != nil {
			if repo_model.IsErrRepoNotExist(err) {
				return nil, errRepoSelection(target, owner)
			}
			return nil, err
		}
		if !slices.Contains(r.RepoIDs, repo.ID) {
			r.RepoIDs = append(r.RepoIDs, repo.ID)
		}
	}
	if err := ValidateRestriction(ctx, owner, r, t.Scope); err != nil {
		return nil, err
	}
	before, err := tokenscope.GetRestriction(ctx, t.ID)
	if err != nil {
		return nil, err
	}
	return r, db.WithTx(ctx, func(ctx context.Context) error {
		if err := tokenscope.SaveRestriction(ctx, r); err != nil {
			return err
		}
		var b map[string]any
		if before != nil {
			b = RestrictionFields(before)
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionTokenRestrict, audit.ScopeFromUser(owner), b, RestrictionFields(r),
			map[string]any{"token": t.Name})
	})
}

// RestrictionFields are the audit fields of a restriction (never a token value).
func RestrictionFields(r *tokenscope.Restriction) map[string]any {
	return map[string]any{"token_id": r.TokenID, "owner_id": r.OwnerID, "repo_ids": r.RepoIDs}
}

// RoleMode maps a role label to its access mode (contract S26 section 2: Reporter read, Developer write,
// Maintainer admin, until the 11-IAM-04 roles slice replaces the map).
func RoleMode(role string) (perm.AccessMode, error) {
	switch role {
	case tokenscope.RoleReporter:
		return perm.AccessModeRead, nil
	case tokenscope.RoleDeveloper:
		return perm.AccessModeWrite, nil
	case tokenscope.RoleMaintainer:
		return perm.AccessModeAdmin, nil
	}
	if row, ok := slithub_role_model.Predefined(role); ok { // slithub: BR-IAM-04-001
		if row.Mode < perm.AccessModeRead { // slithub: BR-IAM-04-001
			return perm.AccessModeNone, unprocessable("role: rule token_role: a token role needs code read") // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		return row.Mode, nil // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	return perm.AccessModeNone, unprocessable("role: rule enum: one of reporter, developer, maintainer")
}

// RoleScope is the token scope of a role.
func RoleScope(role string) string {
	level := "write"
	if mode, err := RoleMode(role); err == nil && mode == perm.AccessModeRead { // slithub: BR-IAM-04-001
		level = "read"
	}
	parts := make([]string, 0, len(resourceCategories))
	for _, c := range resourceCategories {
		parts = append(parts, level+":"+c)
	}
	return strings.Join(parts, ",")
}

// ResourceTokenOptions describe a new project (Repo set) or group (Org set) token.
type ResourceTokenOptions struct {
	Kind      string
	Repo      *repo_model.Repository
	Org       *organization.Organization
	Name      string
	Role      string
	ExpiresAt *time.Time
}

// TargetName names the project or group of opts.
func (opts ResourceTokenOptions) TargetName() string {
	if opts.Kind == tokenscope.KindProject && opts.Repo != nil {
		return opts.Repo.FullName()
	}
	if opts.Org != nil {
		return opts.Org.Name
	}
	return ""
}

// groupRole gives the creator's mode in org: owner, maintainer (write) or none; a non-member gets util.ErrNotExist.
func groupRole(ctx context.Context, doer *user_model.User, org *organization.Organization) (perm.AccessMode, error) {
	if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil || ok {
		return perm.AccessModeOwner, err
	}
	if ok, err := grouprole.IsMaintainer(ctx, doer, org.ID); err != nil || ok {
		return perm.AccessModeWrite, err
	}
	member, err := grouprole.IsMember(ctx, doer, org.ID)
	if err != nil {
		return perm.AccessModeNone, err
	}
	if !member {
		return perm.AccessModeNone, util.NewNotExistErrorf("organization not found")
	}
	return perm.AccessModeRead, nil
}

// MayCreateResourceToken checks the creator of a project or group token (BR-IAM-05-013 Rule 3).
func MayCreateResourceToken(ctx context.Context, doer *user_model.User, opts ResourceTokenOptions) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	mode, err := RoleMode(opts.Role)
	if err != nil {
		return err
	}
	refuse := util.ErrorWrap(util.ErrPermissionDenied, "role: rule maintainer: only owners and maintainers of %s may create access tokens", opts.TargetName())
	switch {
	case opts.Kind == tokenscope.KindProject && opts.Repo != nil:
		p, err := access_model.GetDoerRepoPermission(ctx, opts.Repo, doer)
		if err != nil {
			return err
		}
		if !p.IsAdmin() {
			return refuse
		}
		return nil
	case opts.Kind == tokenscope.KindGroup && opts.Org != nil:
		own, err := groupRole(ctx, doer, opts.Org)
		if err != nil {
			return err
		}
		if own < perm.AccessModeWrite || mode > own {
			return refuse
		}
		return nil
	}
	return unprocessable("kind: rule enum: one of project, group")
}

// MayListResourceTokens checks who may list the bots of a project or group (contract S26 section 2).
func MayListResourceTokens(ctx context.Context, doer *user_model.User, kind string, repo *repo_model.Repository, org *organization.Organization) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	if kind == tokenscope.KindGroup {
		if !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
			return util.NewNotExistErrorf("organization not found")
		}
		own, err := groupRole(ctx, doer, org)
		if err != nil && !errors.Is(err, util.ErrNotExist) {
			return err
		}
		if own < perm.AccessModeWrite {
			return util.ErrorWrap(util.ErrPermissionDenied, "role: rule maintainer: only owners and maintainers of %s may list access tokens", org.Name)
		}
		return nil
	}
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return util.ErrorWrap(util.ErrPermissionDenied, "role: rule maintainer: only owners and maintainers of %s may list access tokens", repo.FullName())
	}
	return nil
}

// ResourceTokenView is one listed bot: login, role, token name and expiry; never a token value.
type ResourceTokenView struct {
	Row       *tokenscope.ResourceToken
	Bot       *user_model.User
	TokenID   int64
	TokenName string
	ExpiresAt *time.Time
	CreatedAt time.Time
}

// ListResourceTokens lists the bots of a project or group after MayListResourceTokens.
func ListResourceTokens(ctx context.Context, doer *user_model.User, kind string, repo *repo_model.Repository, org *organization.Organization, opts db.ListOptions) ([]*ResourceTokenView, int64, error) {
	if err := MayListResourceTokens(ctx, doer, kind, repo, org); err != nil {
		return nil, 0, err
	}
	target := int64(0)
	if kind == tokenscope.KindGroup {
		target = org.ID
	} else {
		target = repo.ID
	}
	rows, n, err := tokenscope.ListResourceTokens(ctx, kind, target, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*ResourceTokenView, 0, len(rows))
	for _, row := range rows {
		bot, err := user_model.GetUserByID(ctx, row.UserID)
		if err != nil {
			continue
		}
		v := &ResourceTokenView{Row: row, Bot: bot, CreatedAt: row.CreatedUnix.AsTime()}
		tokens, err := db.Find[auth_model.AccessToken](ctx, auth_model.ListAccessTokensOptions{UserID: bot.ID})
		if err == nil && len(tokens) > 0 {
			v.TokenID, v.TokenName = tokens[0].ID, tokens[0].Name
			if view := Views(ctx, tokens[:1])[tokens[0].ID]; view != nil && view.ExpiresUnix > 0 {
				at := view.ExpiresUnix.AsTime()
				v.ExpiresAt = &at
			}
		}
		out = append(out, v)
	}
	return out, n, nil
}
