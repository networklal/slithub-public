// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"context"
	"errors"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Audit actions of deploy tokens (R7, R8); the events hold name, username, scopes and expiry, never the token.
var (
	ActionDeployTokenCreate = audit_model.Define("deploy_token_create", "Created a deploy token in {scope}.")
	ActionDeployTokenDelete = audit_model.Define("deploy_token_delete", "Deleted a deploy token in {scope}.")
	// ActionDeployTokenRegenerate: a new value for an existing project token (contract X17b 4.16).
	ActionDeployTokenRegenerate = audit_model.Define("deploy_token_regenerate", "Regenerated a deploy token in {scope}.")
	// ActionDeployTokenPackageWrite: a package upload by a deploy token (contract S43b section 2, R8).
	ActionDeployTokenPackageWrite = audit_model.Define("deploy_token_package_write", "A deploy token uploaded a package in {scope}.")
)

// RecordFileWrite is RecordPackageWrite for a file added to an existing version, where the caller holds only the version.
func RecordFileWrite(ctx context.Context, doer *user_model.User, pv *packages_model.PackageVersion) error {
	if _, ok := user_model.GetDeployKeyUserDeployKeyID(doer); !ok {
		return nil
	}
	p, err := packages_model.GetPackageByID(ctx, pv.PackageID)
	if err != nil {
		return err
	}
	return RecordPackageWrite(ctx, doer, p, pv)
}

// RecordPackageWrite records a package upload by a deploy token inside the caller's write transaction: scope the
// repository of a project token or the organisation of a group token; after holds the key ID, the token name, the
// package type, name and version, never the token or its hash. A doer who is no deploy key user records nothing.
func RecordPackageWrite(ctx context.Context, doer *user_model.User, p *packages_model.Package, pv *packages_model.PackageVersion) error {
	keyID, ok := user_model.GetDeployKeyUserDeployKeyID(doer)
	if !ok {
		return nil
	}
	key, side, err := deploytoken_model.GetForRegistry(ctx, keyID, time.Now())
	if err != nil {
		return err
	}
	var scope audit_model.EntityRef
	if key.RepoID != 0 {
		repo, err := repo_model.GetRepositoryByID(ctx, key.RepoID)
		if err != nil {
			return err
		}
		scope = audit.ScopeFromRepository(repo)
	} else {
		scope = audit.ScopeFromUserID(ctx, side.OwnerID)
	}
	return slithub_audit.RecordTx(ctx, doer, ActionDeployTokenPackageWrite, scope, nil, map[string]any{
		"key_id": keyID, "name": key.Name, "package_type": string(p.Type), "package": p.Name, "version": pv.Version,
	})
}

// StoreRPMErrata commits the merged advisories with their audit event. A concurrent
// edit to the same version must not be overwritten by a merge based on stale metadata.
func StoreRPMErrata(ctx context.Context, doer *user_model.User, pv *packages_model.PackageVersion, metadata string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		n, err := db.GetEngine(ctx).ID(pv.ID).Where("COALESCE(metadata_json, '') = ?", pv.MetadataJSON).
			Cols("metadata_json").Update(&packages_model.PackageVersion{MetadataJSON: metadata})
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("RPM version metadata changed during errata upload")
		}
		return RecordFileWrite(ctx, doer, pv)
	})
}
