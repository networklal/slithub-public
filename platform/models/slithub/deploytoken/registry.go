// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
)

// Kind is the registry a deploy token is presented to (contract S43b section 2).
type Kind string

const (
	KindPackage   Kind = "package"   // /api/packages
	KindContainer Kind = "container" // /v2
)

// registryScope is the registry and the mode of one registry scope name (Rule 1, ruling P1: the virtual registry
// scopes are package scopes; the platform has one package registry and no aggregating proxy).
type registryScope struct {
	kind Kind
	mode perm.AccessMode
}

var registryScopes = map[string]registryScope{
	"read_package_registry":    {KindPackage, perm.AccessModeRead},
	"write_package_registry":   {KindPackage, perm.AccessModeWrite},
	"read_container_registry":  {KindContainer, perm.AccessModeRead},
	"write_container_registry": {KindContainer, perm.AccessModeWrite},
	"read_virtual_registry":    {KindPackage, perm.AccessModeRead},
	"write_virtual_registry":   {KindPackage, perm.AccessModeWrite},
}

// registryMode is the highest mode the scopes of side give on kind; an empty kind means any registry.
func registryMode(side *Side, kind Kind) perm.AccessMode {
	mode := perm.AccessModeNone
	if side == nil {
		return mode
	}
	for s := range strings.SplitSeq(side.Scopes, ",") {
		if rs, ok := registryScopes[s]; ok && (kind == "" || rs.kind == kind) {
			mode = max(mode, rs.mode)
		}
	}
	return mode
}

// RegistryScope is the package token scope side gives on kind; false when it holds no scope of that registry.
func RegistryScope(side *Side, kind Kind) (auth_model.AccessTokenScope, bool) {
	switch registryMode(side, kind) {
	case perm.AccessModeWrite:
		return auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage), true
	case perm.AccessModeRead:
		return auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadPackage), true
	}
	return "", false
}

// GetForRegistry returns the token row and side row of keyID; ErrRefused when either is gone or the token expired.
func GetForRegistry(ctx context.Context, keyID int64, now time.Time) (*deploykey_model.DeployKey, *Side, error) {
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": keyID, "key_type": deploykey_model.KeyTypeToken})
	if err != nil {
		return nil, nil, err
	} else if !has {
		return nil, nil, ErrRefused
	}
	side, err := GetByKey(ctx, keyID)
	if err != nil {
		return nil, nil, err
	} else if side == nil || side.expired(now) {
		return nil, nil, ErrRefused
	}
	return key, side, nil
}

// RegistryUser re-reads the token on a registry request: the deploy key user and the package scope it holds on kind,
// ErrRefused when the token is gone, expired or holds no scope of kind. The scope is returned so that a registry
// JWT issued on one registry never carries its mode to the other (contract S43b section 2, container JWT).
func RegistryUser(ctx context.Context, keyID int64, kind Kind, now time.Time) (*user_model.User, auth_model.AccessTokenScope, error) {
	return registryUser(ctx, keyID, kind, now, nil)
}

// RegistryUserJWT is RegistryUser for a registry JWT issued at issuedUnix (its nbf): ErrRefused when the token was
// regenerated at or after that second, so Regenerate ends every JWT minted from the old value (contract X18a 4.1). A
// token never regenerated refuses issuedUnix 0, a JWT without nbf (fail closed).
func RegistryUserJWT(ctx context.Context, keyID int64, kind Kind, now time.Time, issuedUnix int64) (*user_model.User, auth_model.AccessTokenScope, error) {
	return registryUser(ctx, keyID, kind, now, &issuedUnix)
}

// registryUser is the shared body; issued is nil on the token-value path, which checks the hash and needs no time.
func registryUser(ctx context.Context, keyID int64, kind Kind, now time.Time, issued *int64) (*user_model.User, auth_model.AccessTokenScope, error) {
	_, side, err := GetForRegistry(ctx, keyID, now)
	if err != nil {
		return nil, "", err
	}
	if issued != nil && *issued <= side.RegeneratedUnix {
		return nil, "", ErrRefused
	}
	scope, ok := RegistryScope(side, kind)
	if !ok {
		return nil, "", ErrRefused
	}
	return user_model.NewDeployKeyUserWithKeyID(keyID), scope, nil
}

// RegistryMode is the package mode of token keyID on ownerID (Rule 2, A-138, rulings P2, P24): a group token reaches
// its organisation and every subgroup, a project token the owner of its repository; write with any write registry
// scope, read with any registry scope; none outside the reach, also on a public owner, and for a gone or expired key.
func RegistryMode(ctx context.Context, keyID, ownerID int64) (perm.AccessMode, error) {
	key, side, err := GetForRegistry(ctx, keyID, time.Now())
	if errors.Is(err, ErrRefused) {
		return perm.AccessModeNone, nil
	} else if err != nil {
		return perm.AccessModeNone, err
	}
	reach := false
	if key.RepoID == 0 {
		reach = side.OwnerID != 0 && (side.OwnerID == ownerID || slices.Contains(grouptree.Ancestors(ownerID), side.OwnerID))
	} else {
		repo, err := repo_model.GetRepositoryByID(ctx, key.RepoID)
		if repo_model.IsErrRepoNotExist(err) {
			return perm.AccessModeNone, nil
		} else if err != nil {
			return perm.AccessModeNone, err
		}
		reach = repo.OwnerID == ownerID
	}
	if !reach {
		return perm.AccessModeNone, nil
	}
	return registryMode(side, ""), nil
}

// ProjectPackageAllowed is the per-package rule of a project token (rulings P2, P22): a group token always passes;
// a project token passes on a package linked to its repository, is refused on one linked elsewhere or not linked,
// and passes on a name that does not exist only with canWrite (the push then creates it linked).
func ProjectPackageAllowed(ctx context.Context, keyID, ownerID int64, typ packages_model.Type, name string, canWrite bool) (bool, error) {
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": keyID, "key_type": deploykey_model.KeyTypeToken})
	if err != nil || !has {
		return false, err
	}
	if key.RepoID == 0 {
		return true, nil
	}
	p, err := packages_model.GetPackageByName(ctx, ownerID, typ, name)
	if errors.Is(err, packages_model.ErrPackageNotExist) {
		return canWrite, nil
	} else if err != nil {
		return false, err
	}
	return p.RepoID == key.RepoID, nil
}

// LinkPackage links a package a project token created to its repository and re-checks the link of an existing one
// (ruling P22); a doer who is no deploy key user and a group token pass unchanged.
func LinkPackage(ctx context.Context, doer *user_model.User, p *packages_model.Package, created bool) error {
	keyID, ok := user_model.GetDeployKeyUserDeployKeyID(doer)
	if !ok {
		return nil
	}
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": keyID, "key_type": deploykey_model.KeyTypeToken})
	if err != nil {
		return err
	} else if !has {
		return ErrRefused
	}
	if key.RepoID == 0 {
		return nil
	}
	if created {
		if err := packages_model.SetRepositoryLink(ctx, p.ID, key.RepoID); err != nil {
			return err
		}
		p.RepoID = key.RepoID
		return nil
	}
	if p.RepoID != key.RepoID {
		return ErrRefused
	}
	return nil
}

// RegistryScopeMode is the mode of one registry scope name; false for a repository scope or an unknown name.
func RegistryScopeMode(scope string) (perm.AccessMode, bool) {
	rs, ok := registryScopes[scope]
	return rs.mode, ok
}
