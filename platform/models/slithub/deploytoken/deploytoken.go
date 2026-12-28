// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package deploytoken keeps the slithub side data of a deploy token (contract S43, BR-IAM-05-020): the organisation
// of a group token, the custom username, the scopes, the expiry and, for the reserved name only, the encrypted value
// that pipelines receive. The token itself stays an upstream deploy_key row of KeyTypeToken.
package deploytoken

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/base"
	"gitea.dev/modules/log"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// ReservedName is the token name whose value reaches pipelines as CI_DEPLOY_USER and CI_DEPLOY_PASSWORD.
const ReservedName = "gitlab-deploy-token"

// tokenLength mirrors deployTokenLength of models/deploykey/deploykey_token.go:20 (A-50 robustness constant: 256 bits
// over the 62 alphanumerical characters).
const tokenLength = 43

// Served and known scopes (Rule 1).
const (
	ScopeReadRepository  = "read_repository"
	ScopeWriteRepository = "write_repository"
)

// ErrRefused is a deploy token that may not be used now (expired or a wrong username).
var ErrRefused = errors.New("deploy token refused")

// RuleError is a refused input (scopes, name); Msg names the field and the rule.
type RuleError struct{ Msg string }

func (e *RuleError) Error() string { return e.Msg }

// Side is the slithub row of one deploy token.
type Side struct {
	ID          int64  `xorm:"pk autoincr"`
	KeyID       int64  `xorm:"NOT NULL UNIQUE"`
	OwnerID     int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	Username    string `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	Scopes      string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	SecretEnc   string `xorm:"TEXT NOT NULL DEFAULT ''"`
	// RegeneratedUnix is the second of the last Regenerate, 0 = never; a registry JWT issued at or before it is refused.
	RegeneratedUnix int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (Side) TableName() string { return "slithub_deploy_token" }

func init() {
	db.RegisterModel(new(Side))
}

// ParseScopes checks a scope list and returns the repository access mode and the stored form; every registry
// scope is served (contract S43b, ruling P1).
func ParseScopes(scopes []string) (perm.AccessMode, string, error) {
	if len(scopes) == 0 {
		return perm.AccessModeNone, "", &RuleError{"scopes: rule scope_required: at least one scope is needed"}
	}
	var out []string
	for _, s := range scopes {
		switch {
		case s == ScopeReadRepository || s == ScopeWriteRepository || registryScopes[s].kind != "":
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		default:
			return perm.AccessModeNone, "", &RuleError{"scopes: rule scope_known: unknown scope " + s}
		}
	}
	// The repository mode is none for a registry-only list (contract S43b section 2, least privilege: no clone).
	mode := perm.AccessModeNone
	if slices.Contains(out, ScopeWriteRepository) {
		mode = perm.AccessModeWrite
	} else if slices.Contains(out, ScopeReadRepository) {
		mode = perm.AccessModeRead
	}
	return mode, strings.Join(out, ","), nil
}

// ScopesOfMode is the scope form of an access mode, for tokens made through keys/tokens.
func ScopesOfMode(mode perm.AccessMode) string {
	if mode >= perm.AccessModeWrite {
		return ScopeReadRepository + "," + ScopeWriteRepository
	}
	return ScopeReadRepository
}

// ShownUsername is the username a token is used with: the custom one, else deploy-token-<key id>.
func (s *Side) ShownUsername(keyID int64) string {
	if s != nil && s.Username != "" {
		return s.Username
	}
	return fmt.Sprintf("deploy-token-%d", keyID)
}

// Seal stores the encrypted token value on the side row when the token has the reserved name.
func (s *Side) Seal(name, token string) error {
	if name != ReservedName {
		return nil
	}
	enc, err := secret_module.EncryptSecret(setting.SecretKey, token)
	if err != nil {
		return err
	}
	s.SecretEnc = enc
	return nil
}

func (s *Side) expired(now time.Time) bool { return s.ExpiresUnix > 0 && now.Unix() >= s.ExpiresUnix }

// GetByKey returns the side row of a deploy key, nil when it has none (an upstream token).
func GetByKey(ctx context.Context, keyID int64) (*Side, error) {
	s, has, err := db.Get[Side](ctx, builder.Eq{"key_id": keyID})
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// Insert writes a side row.
func Insert(ctx context.Context, s *Side) error { return db.Insert(ctx, s) }

// UpdateSecret stores the sealed value of an existing side row; a row that is gone is an error, so a regenerated
// reserved token never leaves pipelines the old value (contract X17b 4.16, A-326).
func UpdateSecret(ctx context.Context, s *Side) error {
	n, err := db.GetEngine(ctx).ID(s.ID).Cols("secret_enc").Update(s)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("deploy token side row %d: secret update affected %d rows", s.ID, n)
	}
	return nil
}

// MarkRegenerated stores s.RegeneratedUnix; a row that is gone is an error, so a Regenerate never ends without the time
// that ends the old value's registry JWTs (contract X18a 4.1).
func MarkRegenerated(ctx context.Context, s *Side) error {
	n, err := db.GetEngine(ctx).ID(s.ID).Cols("regenerated_unix").Update(s)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("deploy token side row %d: regenerated time update affected %d rows", s.ID, n)
	}
	return nil
}

// DeleteByKey removes the side row of a deploy key (the deploy_key row is removed by its caller).
func DeleteByKey(ctx context.Context, keyID int64) error {
	_, err := db.GetEngine(ctx).Where("key_id = ?", keyID).Delete(new(Side))
	return err
}

// DeleteOwnerRows removes the group tokens of an organisation: their deploy_key rows (RepoID 0), then the side rows.
func DeleteOwnerRows(ctx context.Context, orgID int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		ids := make([]int64, 0)
		if err := db.GetEngine(ctx).Table("slithub_deploy_token").Where("owner_id = ?", orgID).Cols("key_id").Find(&ids); err != nil {
			return err
		}
		if len(ids) > 0 {
			if _, err := db.GetEngine(ctx).Where(builder.In("id", ids).And(builder.Eq{"repo_id": 0})).Delete(new(deploykey_model.DeployKey)); err != nil {
				return err
			}
		}
		_, err := db.GetEngine(ctx).Where("owner_id = ?", orgID).Delete(new(Side))
		return err
	})
}

// groupKeyCond selects the group token rows of an organisation (deploy_key joined to its side row).
func groupKeyCond(orgID int64) builder.Cond {
	return builder.Eq{"deploy_key.repo_id": 0, "deploy_key.key_type": deploykey_model.KeyTypeToken, "slithub_deploy_token.owner_id": orgID}
}

// NewGroupToken creates a group token of orgID: a deploy_key row with RepoID 0 and the side row, in one transaction;
// the name is unique per organisation. The plaintext is only on the returned key.
func NewGroupToken(ctx context.Context, orgID int64, name string, mode perm.AccessMode, side *Side) (*deploykey_model.DeployKey, error) {
	key := &deploykey_model.DeployKey{KeyType: deploykey_model.KeyTypeToken, Name: name, Mode: mode}
	key.Token = deploykey_model.DeployTokenPrefix + util.CryptoRandomString(tokenLength)
	key.TokenHash = base.EncodeSha256(key.Token)
	key.Fingerprint = key.Token[:len(deploykey_model.DeployTokenPrefix)+2] + "********" + key.Token[len(key.Token)-2:]
	return key, db.WithTx(ctx, func(ctx context.Context) error {
		n, err := db.GetEngine(ctx).Table("deploy_key").Join("INNER", "slithub_deploy_token", "slithub_deploy_token.key_id = deploy_key.id").
			Where(groupKeyCond(orgID).And(builder.Eq{"deploy_key.name": name})).Count()
		if err != nil {
			return err
		} else if n > 0 {
			return &RuleError{"name: rule name_unique: a deploy token of this name exists in this group"}
		}
		if err := db.Insert(ctx, key); err != nil {
			return err
		}
		side.KeyID, side.OwnerID = key.ID, orgID
		if err := side.Seal(name, key.Token); err != nil {
			return err
		}
		return db.Insert(ctx, side)
	})
}

// GroupKeyFor returns the group token keyID when it reaches a repository of repoOwnerID: its organisation is the
// owner or one of the owner's ancestor groups. Nil when it does not (Rule 2: group tokens only to child projects).
func GroupKeyFor(ctx context.Context, repoOwnerID, keyID int64) (*deploykey_model.DeployKey, error) {
	key, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"id": keyID, "repo_id": 0, "key_type": deploykey_model.KeyTypeToken})
	if err != nil || !has {
		return nil, err
	}
	side, err := GetByKey(ctx, keyID)
	if err != nil || side == nil || side.OwnerID == 0 {
		return nil, err
	}
	if side.OwnerID == repoOwnerID || slices.Contains(grouptree.Ancestors(repoOwnerID), side.OwnerID) {
		return key, nil
	}
	return nil, nil
}

// CheckUse refuses an expired token and, with a custom username, any other Basic username or the token sent as the
// username (compared case-sensitively). A token without a side row passes (upstream behaviour).
func CheckUse(ctx context.Context, keyID int64, basicUser string, tokenAsUser bool, now time.Time) error {
	side, err := GetByKey(ctx, keyID)
	if err != nil || side == nil {
		return err
	}
	if side.expired(now) {
		return ErrRefused
	}
	if side.Username != "" && (tokenAsUser || basicUser != side.Username) {
		return ErrRefused
	}
	return nil
}

// reservedIn returns the key ID and side row of the newest usable reserved token matching cond, 0 when none.
func reservedIn(ctx context.Context, cond builder.Cond, now time.Time) (int64, *Side, error) {
	ids := make([]int64, 0)
	if err := db.GetEngine(ctx).Table("deploy_key").Join("INNER", "slithub_deploy_token", "slithub_deploy_token.key_id = deploy_key.id").
		Where(cond.And(builder.Eq{"deploy_key.name": ReservedName, "deploy_key.key_type": deploykey_model.KeyTypeToken}).And(builder.Neq{"slithub_deploy_token.secret_enc": ""})).
		Cols("deploy_key.id").Desc("deploy_key.id").Find(&ids); err != nil {
		return 0, nil, err
	}
	for _, id := range ids {
		side, err := GetByKey(ctx, id)
		if err != nil {
			return 0, nil, err
		}
		if side != nil && !side.expired(now) {
			return id, side, nil
		}
	}
	return 0, nil, nil
}

// Reserved gives the deploy user and password of the pipelines of repo: a usable reserved project token of the
// repository, else the nearest usable reserved group token of the owner, then its ancestors parent first. A selected
// value that cannot be decrypted makes the variables absent, without trying another token; database errors stay errors.
func Reserved(ctx context.Context, repo *repo_model.Repository) (username, password string, ok bool, err error) {
	now := time.Now()
	keyID, side, err := reservedIn(ctx, builder.Eq{"deploy_key.repo_id": repo.ID}, now)
	if err != nil {
		return "", "", false, err
	}
	for _, owner := range append([]int64{repo.OwnerID}, grouptree.Ancestors(repo.OwnerID)...) {
		if keyID != 0 {
			break
		}
		if keyID, side, err = reservedIn(ctx, builder.Eq{"deploy_key.repo_id": 0, "slithub_deploy_token.owner_id": owner}, now); err != nil {
			return "", "", false, err
		}
	}
	if keyID == 0 {
		return "", "", false, nil
	}
	pw, err := secret_module.DecryptSecret(setting.SecretKey, side.SecretEnc)
	if err != nil {
		log.Error("slithub deploy token %d: the reserved value cannot be decrypted", keyID) // never the error: it may quote the value (A-320)
		return "", "", false, nil
	}
	return side.ShownUsername(keyID), pw, true, nil
}
