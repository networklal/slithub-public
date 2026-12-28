// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"net/http"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionDeployKeyExpirySet records the expiry of a new deploy key (BR-REPO-03-031).
var ActionDeployKeyExpirySet = audit_model.Define("deploy_key_expiry_set", "Set a deploy key expiry.")

// AddDeployKey adds an SSH deploy key with an optional expiry. The key, its expiry and the audit event commit
// together, so no key exists without its expiry. A public key serves one deploy key only (BR-IAM-05-021).
func AddDeployKey(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name, content string, mode perm.AccessMode, expiresAt *time.Time) (*deploykey_model.DeployKey, error) {
	if expiresAt != nil && !expiresAt.After(time.Now()) {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule min: the expiry must be in the future")
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*deploykey_model.DeployKey, error) {
		key, err := deploykey_model.AddDeployKeySSH(ctx, repo.ID, name, content, mode)
		if err != nil { // slithub: BR-GOV-02-001
			return nil, err // slithub: BR-GOV-02-001
		}
		if err := slithub_audit.RecordTxWith(ctx, doer, audit_model.RepositoryDeployKeyAdd, audit.ScopeFromRepository(repo), nil, // slithub: BR-GOV-02-001
			map[string]any{"key_id": key.KeyID, "name": key.Name, "fingerprint": key.Fingerprint, "access_mode": key.Mode.ToString()}, // slithub: BR-GOV-02-001
			map[string]any{"deploy_key": key.Name}); err != nil { // slithub: BR-GOV-02-001
			return nil, err // slithub: BR-GOV-02-001
		}
		if expiresAt == nil { // slithub: BR-GOV-02-001
			return key, nil // slithub: BR-GOV-02-001
		}
		if err := slithub_credential_model.DeleteKeyExpiry(ctx, key.KeyID); err != nil {
			return nil, err
		}
		if err := db.Insert(ctx, &slithub_credential_model.KeyExpiry{KeyID: key.KeyID, ExpiresUnix: timeutil.TimeStamp(expiresAt.Unix())}); err != nil {
			return nil, err
		}
		return key, slithub_audit.RecordTx(ctx, doer, ActionDeployKeyExpirySet, audit.ScopeFromRepository(repo), nil,
			map[string]any{"key_id": key.KeyID, "name": key.Name, "expires_at": expiresAt.UTC().Format(time.RFC3339)})
	})
}

// DeployKeyExpiry is the expiry of one deploy key for display.
type DeployKeyExpiry struct {
	At      timeutil.TimeStamp
	Expired bool
}

// DeployKeyExpiries maps deploy key IDs to their expiry; a key without one is absent.
func DeployKeyExpiries(ctx context.Context, keys []*deploykey_model.DeployKey) (map[int64]*DeployKeyExpiry, error) {
	ids := make([]int64, 0, len(keys))
	for _, k := range keys {
		if k.KeyType != deploykey_model.KeyTypeToken {
			ids = append(ids, k.KeyID)
		}
	}
	res := map[int64]*DeployKeyExpiry{}
	if len(ids) == 0 {
		return res, nil
	}
	rows := []*slithub_credential_model.KeyExpiry{}
	if err := db.GetEngine(ctx).In("key_id", ids).Find(&rows); err != nil {
		return nil, err
	}
	byKey := map[int64]timeutil.TimeStamp{}
	for _, r := range rows {
		byKey[r.KeyID] = r.ExpiresUnix
	}
	for _, k := range keys {
		if at, ok := byKey[k.KeyID]; ok && k.KeyType != deploykey_model.KeyTypeToken {
			res[k.ID] = &DeployKeyExpiry{At: at, Expired: at <= timeutil.TimeStampNow()}
		}
	}
	return res, nil
}

// RefuseDeployKey refuses an expired deploy key, and any deploy key of a user-owned repository whose owner account
// is inactive or may not sign in; it writes the error and returns true. It fails closed.
func RefuseDeployKey(ctx PrivateContext, key *asymkey_model.PublicKey, repo *repo_model.Repository) bool {
	expired, err := slithub_credential_model.KeyExpired(ctx, key.ID)
	if err != nil {
		ctx.PrivateInternalErrorf("Unable to read the expiry of key %d: %v", key.ID, err)
		return true
	}
	if expired {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Deploy key %d has expired", key.ID)
		return true
	}
	if err := repo.LoadOwner(ctx); err != nil {
		ctx.PrivateInternalErrorf("Unable to read the owner of repository %d: %v", repo.ID, err)
		return true
	}
	if !repo.Owner.IsOrganization() && (!repo.Owner.IsActive || repo.Owner.ProhibitLogin) {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Deploy key %d is refused: the repository owner account is disabled", key.ID)
		return true
	}
	return false
}
