// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package deploytoken creates, lists and deletes project and group deploy tokens (contract S43, BR-IAM-05-020).
// Every function takes the doer and checks its permission itself (R5); every write records its audit event in the
// same transaction (R8).
package deploytoken

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_role "gitea.dev/services/slithub/role"

	"xorm.io/builder"
)

// Error is a refusal with its HTTP status and a message naming the rule.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

// AsError returns the refusal inside err.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

var (
	errNotManager = &Error{http.StatusForbidden, "user should be a repository administrator or hold a role with manage_deploy_tokens"}
	errNotOwner   = &Error{http.StatusForbidden, "Must be an organization owner"}
	errNotFound   = &Error{http.StatusNotFound, "deploy token not found"}
	errAboveDoer  = &Error{http.StatusForbidden, "scopes: rule no_grant_above_doer: write_repository needs write access to the code of the repository"}
	// errReadAboveDoer: a read token needs code read for its doer (contract X16h, A-138).
	errReadAboveDoer = &Error{http.StatusForbidden, "scopes: rule no_grant_above_doer: read_repository needs read access to the code of the repository"}
	// errWikiAboveDoer and errWikiReadAboveDoer: the wiki of an enabled unit needs the same grant as the code (contract X17b 4.19).
	errWikiAboveDoer     = &Error{http.StatusForbidden, "scopes: rule no_grant_above_doer: write_repository needs write access to the wiki of the repository"}
	errWikiReadAboveDoer = &Error{http.StatusForbidden, "scopes: rule no_grant_above_doer: read_repository needs read access to the wiki of the repository"}
	errUsernameFmt       = &Error{http.StatusUnprocessableEntity, "username: rule username_format: letters, digits, dash, underscore and dot only"}
)

// usernameRe is the AlphaDashDot form of a custom username.
var usernameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Options are the fields of a new token.
type Options struct {
	Name      string
	Username  string
	Scopes    []string
	ExpiresAt *time.Time
}

// Token is a deploy token with its side row (nil for an upstream token without one).
type Token struct {
	Key  *deploykey_model.DeployKey
	Side *deploytoken_model.Side
}

// Username is the username the token is used with.
func (t *Token) Username() string { return t.Side.ShownUsername(t.Key.ID) }

// Scopes lists the scopes; an upstream token without side row has the scopes of its mode.
func (t *Token) Scopes() []string {
	if t.Side != nil && t.Side.Scopes != "" {
		return strings.Split(t.Side.Scopes, ",")
	}
	return strings.Split(deploytoken_model.ScopesOfMode(t.Key.Mode), ",")
}

// ExpiresAt is the expiry, nil when none.
func (t *Token) ExpiresAt() *time.Time {
	if t.Side == nil || t.Side.ExpiresUnix == 0 {
		return nil
	}
	e := time.Unix(t.Side.ExpiresUnix, 0).UTC()
	return &e
}

func expiresUnix(at *time.Time) int64 {
	if at == nil {
		return 0
	}
	return at.Unix()
}

// parse checks the username and the scopes of opt and returns the mode and the side row to insert.
func parse(opt Options) (perm.AccessMode, *deploytoken_model.Side, error) {
	if opt.Username != "" && !usernameRe.MatchString(opt.Username) {
		return perm.AccessModeNone, nil, errUsernameFmt
	}
	mode, scopes, err := deploytoken_model.ParseScopes(opt.Scopes)
	if err != nil {
		return perm.AccessModeNone, nil, &Error{http.StatusUnprocessableEntity, err.Error()}
	}
	return mode, &deploytoken_model.Side{Username: opt.Username, Scopes: scopes, ExpiresUnix: expiresUnix(opt.ExpiresAt)}, nil
}

func mayManageRepo(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	ok, err := slithub_role.MayManageDeployTokens(ctx, doer, repo)
	if err != nil {
		return err
	}
	if !ok {
		return errNotManager
	}
	return nil
}

func mayManageOrg(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if doer == nil || doer.ID <= 0 {
		return errNotOwner
	}
	if doer.IsAdmin {
		return nil
	}
	ok, err := organization.IsOrganizationOwner(ctx, org.ID, doer.ID)
	if err != nil {
		return err
	}
	if !ok {
		return errNotOwner
	}
	return nil
}

// eventFields are the audited fields of a token, never its value or hash.
func eventFields(t *Token) map[string]any {
	f := map[string]any{"name": t.Key.Name, "username": t.Username(), "scopes": t.Scopes()}
	if e := t.ExpiresAt(); e != nil {
		f["expires_at"] = e.Format(time.RFC3339)
	}
	return f
}

// addRepoToken adds a project token and its side row and records the event, inside the caller's transaction.
func addRepoToken(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name string, mode perm.AccessMode, side *deploytoken_model.Side) (*Token, error) {
	var t *Token
	err := db.WithTx(ctx, func(ctx context.Context) error {
		key, err := deploykey_model.AddDeployKeyToken(ctx, repo.ID, name, mode)
		if err != nil {
			return err
		}
		side.KeyID = key.ID
		if err := side.Seal(name, key.Token); err != nil {
			return err
		}
		if err := deploytoken_model.Insert(ctx, side); err != nil {
			return err
		}
		t = &Token{Key: key, Side: side}
		return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenCreate, audit.ScopeFromRepository(repo), nil, eventFields(t))
	})
	return t, err
}

// checkRepoDoer holds the doer checks of the project token create and regenerate paths: the manager rule (R5
// re-check) and no grant above the doer (A-138) on every unit the token reaches (contracts X16h 4.1, X17b 4.19).
func checkRepoDoer(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, mode perm.AccessMode) error {
	if err := mayManageRepo(ctx, doer, repo); err != nil {
		return err
	}
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if err := repo.LoadUnits(ctx); err != nil { // UnitEnabled only logs a load error and would skip the wiki check
		return err
	}
	return checkRepoUnits(mode, p.UnitAccessMode(unit.TypeCode), p.UnitAccessMode(unit.TypeWiki), repo.UnitEnabled(ctx, unit.TypeWiki))
}

// checkRepoUnits decides the grant of a token on the effective unit modes of the doer: the code first, then the wiki
// while the repository has the wiki unit, because a deploy token reaches both (contract X17o).
func checkRepoUnits(requested, code, wiki perm.AccessMode, wikiEnabled bool) error {
	if requested >= perm.AccessModeWrite && code < perm.AccessModeWrite {
		return errAboveDoer
	}
	if code < perm.AccessModeRead {
		return errReadAboveDoer
	}
	if !wikiEnabled {
		return nil
	}
	if requested >= perm.AccessModeWrite && wiki < perm.AccessModeWrite {
		return errWikiAboveDoer
	}
	if wiki < perm.AccessModeRead {
		return errWikiReadAboveDoer
	}
	return nil
}

// CreateForRepo creates a project deploy token (Maintainer or Owner, no grant above the doer, A-138).
func CreateForRepo(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opt Options) (*Token, error) {
	mode, side, err := parse(opt)
	if err != nil {
		return nil, err
	}
	if err := checkRepoDoer(ctx, doer, repo, mode); err != nil {
		return nil, err
	}
	if err := checkRegistryDoer(ctx, doer, repo, side); err != nil {
		return nil, err
	}
	return addRepoToken(ctx, doer, repo, opt.Name, mode, side)
}

// checkRegistryDoer: each registry scope of a project token needs the doer's package mode on the owner of the
// repository at least the scope's mode (A-138, contract S43b section 2); site administrators pass, a barred instance owner does not.
func checkRegistryDoer(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, side *deploytoken_model.Side) error {
	doer = slithub_role_model.InstanceOwnerView(ctx, doer, repo) // a barred owner's flag must not reach ownerPackageMode
	if doer.IsAdmin {
		return nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	have, err := ownerPackageMode(ctx, repo.Owner, doer)
	if err != nil {
		return err
	}
	for _, s := range strings.Split(side.Scopes, ",") {
		need, ok := deploytoken_model.RegistryScopeMode(s)
		if !ok || have >= need {
			continue
		}
		return &Error{http.StatusForbidden, fmt.Sprintf("scopes: rule no_grant_above_doer: %s needs package %s access on the owner of the repository", s, util.Iif(need >= perm.AccessModeWrite, "write", "read"))}
	}
	return nil
}

// ownerPackageMode is the package mode of a signed-in doer on owner: a copy of the signed-in branches of
// determineAccessMode (services/context/package.go:142-186; services may not import services/context here):
// organisation authorize level, team package units, the slithub package role, visibility read; for a user owner the
// owner mode for the owner and read on a visible owner.
func ownerPackageMode(ctx context.Context, owner, doer *user_model.User) (perm.AccessMode, error) {
	if !doer.IsActive || doer.ProhibitLogin {
		return perm.AccessModeNone, nil
	}
	if !owner.IsOrganization() {
		if doer.ID == owner.ID {
			return perm.AccessModeOwner, nil
		} else if owner.Visibility.IsPublic() || (owner.Visibility.IsLimited() && !doer.IsRestricted) {
			return perm.AccessModeRead, nil
		}
		return perm.AccessModeNone, nil
	}
	org := organization.OrgFromUser(owner)
	mode, err := org.GetOrgUserMaxAuthorizeLevel(ctx, doer.ID)
	if err != nil {
		return mode, err
	}
	if mode < perm.AccessModeWrite {
		teams, err := organization.GetUserOrgTeams(ctx, org.ID, doer.ID)
		if err != nil {
			return mode, err
		}
		for _, t := range teams {
			mode = max(mode, t.UnitAccessMode(ctx, unit.TypePackages))
		}
	}
	m, err := slithub_role_model.PackageMode(ctx, org.ID, doer.ID)
	if err != nil {
		return mode, err
	}
	mode = max(mode, m)
	if mode == perm.AccessModeNone && organization.HasOrgOrUserVisible(ctx, owner, doer) {
		mode = perm.AccessModeRead
	}
	return mode, nil
}

// CreateFromKeysRoute serves the upstream POST keys/tokens with the same doer checks as CreateForRepo
// (checkRepoDoer, contract X16h); the side row holds the scopes of the mode and the optional expiry; errors of
// AddDeployKeyToken return unchanged.
func CreateFromKeysRoute(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, title string, mode perm.AccessMode, expiresAt *time.Time) (*deploykey_model.DeployKey, error) {
	if err := checkRepoDoer(ctx, doer, repo, mode); err != nil {
		return nil, err
	}
	t, err := addRepoToken(ctx, doer, repo, title, mode, &deploytoken_model.Side{Scopes: deploytoken_model.ScopesOfMode(mode), ExpiresUnix: expiresUnix(expiresAt)})
	if err != nil {
		return nil, err
	}
	return t.Key, nil
}

// Regenerate gives a project deploy token a new value with the doer checks of the create paths. The side row's sealed
// value, a missing side row and the audit event are written in the same transaction, so any error keeps the old value
// valid and matching (contract X17b 4.16). Errors of the key lookup return unchanged.
func Regenerate(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) (*deploykey_model.DeployKey, error) {
	key, err := deploykey_model.GetDeployKeyByID(ctx, repo.ID, id)
	if err != nil {
		return nil, err
	}
	if key.KeyType != deploykey_model.KeyTypeToken {
		return nil, deploykey_model.ErrDeployKeyNotExist{ID: id, RepoID: repo.ID}
	}
	if err := checkRepoDoer(ctx, doer, repo, key.Mode); err != nil {
		return nil, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		side, err := deploytoken_model.GetByKey(ctx, key.ID)
		if err != nil {
			return err
		}
		if side != nil { // registry scopes need the doer's package mode, as on creation (A-138, A-326); a legacy key has none
			if err := checkRegistryDoer(ctx, doer, repo, side); err != nil {
				return err
			}
		}
		before := eventFields(&Token{Key: key, Side: side})
		if key, err = deploykey_model.RegenerateDeployKeyToken(ctx, repo.ID, id); err != nil {
			return err
		}
		now := time.Now().Unix() // registry JWTs issued at or before this second end with the old value (X18a 4.1)
		if side == nil {         // a token of the old web form gets the rows of a new one
			side = &deploytoken_model.Side{KeyID: key.ID, Scopes: deploytoken_model.ScopesOfMode(key.Mode), RegeneratedUnix: now}
			if err := side.Seal(key.Name, key.Token); err != nil {
				return err
			}
			if err := deploytoken_model.Insert(ctx, side); err != nil {
				return err
			}
		} else if key.Name == deploytoken_model.ReservedName { // other names hold no sealed value to renew
			if err := side.Seal(key.Name, key.Token); err != nil {
				return err
			}
			if err := deploytoken_model.UpdateSecret(ctx, side); err != nil {
				return err
			}
		}
		if side.RegeneratedUnix != now { // not the legacy row, which carries the time from its insert
			side.RegeneratedUnix = now
			if err := deploytoken_model.MarkRegenerated(ctx, side); err != nil {
				return err
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenRegenerate, audit.ScopeFromRepository(repo), before, eventFields(&Token{Key: key, Side: side}))
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}

// CreateForOrg creates a group deploy token (organisation owners and site administrators).
func CreateForOrg(ctx context.Context, doer *user_model.User, org *organization.Organization, opt Options) (*Token, error) {
	if err := mayManageOrg(ctx, doer, org); err != nil {
		return nil, err
	}
	mode, side, err := parse(opt)
	if err != nil {
		return nil, err
	}
	var t *Token
	err = db.WithTx(ctx, func(ctx context.Context) error {
		key, err := deploytoken_model.NewGroupToken(ctx, org.ID, opt.Name, mode, side)
		if err != nil {
			return err
		}
		t = &Token{Key: key, Side: side}
		return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenCreate, audit.ScopeFromUser(org.AsUser()), nil, eventFields(t))
	})
	var re *deploytoken_model.RuleError
	if errors.As(err, &re) {
		return nil, &Error{http.StatusUnprocessableEntity, re.Msg}
	}
	return t, err
}

func withSides(ctx context.Context, keys []*deploykey_model.DeployKey) ([]*Token, error) {
	out := make([]*Token, 0, len(keys))
	for _, k := range keys {
		side, err := deploytoken_model.GetByKey(ctx, k.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, &Token{Key: k, Side: side})
	}
	return out, nil
}

// ListForRepo lists the deploy tokens of a repository, newest first.
func ListForRepo(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opts db.ListOptions) ([]*Token, int64, error) {
	if err := mayManageRepo(ctx, doer, repo); err != nil {
		return nil, 0, err
	}
	cond := builder.Eq{"repo_id": repo.ID, "key_type": deploykey_model.KeyTypeToken}
	keys := make([]*deploykey_model.DeployKey, 0)
	sess := db.GetEngine(ctx).Where(cond).Desc("id")
	db.SetSessionPagination(sess, &opts)
	total, err := sess.FindAndCount(&keys)
	if err != nil {
		return nil, 0, err
	}
	list, err := withSides(ctx, keys)
	return list, total, err
}

// ListForOrg lists the group deploy tokens of an organisation, newest first.
func ListForOrg(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*Token, int64, error) {
	if err := mayManageOrg(ctx, doer, org); err != nil {
		return nil, 0, err
	}
	keys := make([]*deploykey_model.DeployKey, 0)
	sess := db.GetEngine(ctx).Table("deploy_key").Join("INNER", "slithub_deploy_token", "slithub_deploy_token.key_id = deploy_key.id").
		Where(builder.Eq{"deploy_key.repo_id": 0, "deploy_key.key_type": deploykey_model.KeyTypeToken, "slithub_deploy_token.owner_id": org.ID}).
		Cols("deploy_key.*").Desc("deploy_key.id")
	db.SetSessionPagination(sess, &opts)
	total, err := sess.FindAndCount(&keys)
	if err != nil {
		return nil, 0, err
	}
	list, err := withSides(ctx, keys)
	return list, total, err
}

// DeleteForRepo deletes a project deploy token; an ID that is no token of the repository answers 404.
func DeleteForRepo(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) error {
	if err := mayManageRepo(ctx, doer, repo); err != nil {
		return err
	}
	key, err := deploykey_model.GetDeployKeyByID(ctx, repo.ID, id)
	if deploykey_model.IsErrDeployKeyNotExist(err) || (err == nil && key.KeyType != deploykey_model.KeyTypeToken) {
		return errNotFound
	} else if err != nil {
		return err
	}
	side, err := deploytoken_model.GetByKey(ctx, key.ID)
	if err != nil {
		return err
	}
	before := eventFields(&Token{Key: key, Side: side})
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := asymkey_service.DeleteDeployKey(ctx, repo, id); err != nil { // the side row goes with it (deleteDeployKeyFromDB hook)
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenDelete, audit.ScopeFromRepository(repo), before, nil)
	})
}

// DeleteForOrg deletes a group deploy token and its side row.
func DeleteForOrg(ctx context.Context, doer *user_model.User, org *organization.Organization, id int64) error {
	if err := mayManageOrg(ctx, doer, org); err != nil {
		return err
	}
	side, err := deploytoken_model.GetByKey(ctx, id)
	if err != nil {
		return err
	}
	if side == nil || side.OwnerID != org.ID {
		return errNotFound
	}
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": id, "repo_id": 0, "key_type": deploykey_model.KeyTypeToken})
	if err != nil {
		return err
	} else if !has {
		return errNotFound
	}
	before := eventFields(&Token{Key: key, Side: side})
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.DeleteByID[deploykey_model.DeployKey](ctx, key.ID); err != nil {
			return fmt.Errorf("delete deploy token [%d]: %w", key.ID, err)
		}
		if err := deploytoken_model.DeleteByKey(ctx, key.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenDelete, audit.ScopeFromUser(org.AsUser()), before, nil)
	})
}

// Created is the creation time of a token.
func (t *Token) Created() time.Time { return t.Key.CreatedUnix.AsTime().UTC() }
