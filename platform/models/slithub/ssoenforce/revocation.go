// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Revocation is a row of slithub_sso_revocation (contract S41 section 3, BR-IAM-06-029): the credential stays,
// its SSO authorizations for OwnerID (0 the instance) are gone and it can never be authorized there again.
type Revocation struct {
	ID           int64  `xorm:"pk autoincr"`
	OwnerID      int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	Kind         string `xorm:"VARCHAR(16) NOT NULL UNIQUE(owner_kind_cred)"`
	CredentialID int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	UserID       int64  `xorm:"NOT NULL INDEX"`
	Fingerprint  string `xorm:"VARCHAR(255) NOT NULL DEFAULT '' INDEX"`
	RevokedBy    int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL"`
}

func (Revocation) TableName() string { return "slithub_sso_revocation" }

func init() {
	db.RegisterModel(new(Revocation))
}

// keyDeploy is asymkey.KeyTypeDeploy; deploy keys are not SSO credentials (S33 exemption).
const keyDeploy = 2

// FindRevocation returns the first revocation row of the credential for one of ownerIDs, nil without one; an SSH
// key also matches by fingerprint, so a deleted and re-added key stays revoked.
func FindRevocation(ctx context.Context, ownerIDs []int64, kind string, id int64, fingerprint string) (*Revocation, error) {
	if len(ownerIDs) == 0 {
		return nil, nil
	}
	match := builder.Expr("credential_id = ?", id)
	if fingerprint != "" {
		match = builder.Or(match, builder.Eq{"fingerprint": fingerprint})
	}
	r := &Revocation{}
	has, err := db.GetEngine(ctx).Where(builder.In("owner_id", ownerIDs).And(builder.Eq{"kind": kind}, match)).Asc("owner_id").Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

// IsRevoked reports whether the credential is revoked for one of ownerIDs.
func IsRevoked(ctx context.Context, ownerIDs []int64, kind string, id int64, fingerprint string) (bool, error) {
	r, err := FindRevocation(ctx, ownerIDs, kind, id, fingerprint)
	return r != nil, err
}

type revCandidate struct {
	ID          int64
	UserID      int64
	Fingerprint string
}

// candidates lists the credentials of kind owned by userIDs (nil: every individual user).
func candidates(ctx context.Context, kind string, userIDs []int64) ([]revCandidate, error) {
	var out []revCandidate
	if userIDs != nil && len(userIDs) == 0 {
		return out, nil
	}
	table, owner, cols := "access_token", "access_token.uid", "access_token.id AS id, access_token.uid AS user_id, '' AS fingerprint"
	var cond builder.Cond = builder.Eq{"`user`.type": 0} // user_model.UserTypeIndividual
	switch kind {
	case KindToken:
	case KindSSHKey:
		table, owner, cols = "public_key", "public_key.owner_id", "public_key.id AS id, public_key.owner_id AS user_id, public_key.fingerprint AS fingerprint"
		cond = cond.And(builder.Neq{"public_key.type": keyDeploy})
	default:
		return out, nil
	}
	if userIDs != nil {
		cond = cond.And(builder.In(owner, userIDs))
	}
	return out, db.GetEngine(ctx).Table(table).Join("INNER", "`user`", "`user`.id = "+owner).Where(cond).
		Select(cols).OrderBy(table + ".id").Find(&out)
}

// RevokeCredentials revokes for ownerID every credential of kind (token or ssh_key) owned by userIDs (nil: every
// individual user) that is not yet revoked there: it inserts the row and deletes the credential's authorizations of
// ownerID, or of every unit when ownerID is 0. It runs in the caller's transaction; users maps each owner of a newly
// revoked credential to the number revoked.
func RevokeCredentials(ctx context.Context, ownerID, doerID int64, kind string, userIDs []int64) (tokens, keys int64, users map[int64]int64, err error) {
	rows, err := candidates(ctx, kind, userIDs)
	if err != nil {
		return 0, 0, nil, err
	}
	now := int64(timeutil.TimeStampNow())
	users = map[int64]int64{}
	for _, c := range rows {
		has, err := db.GetEngine(ctx).Where("owner_id = ? AND kind = ? AND credential_id = ?", ownerID, kind, c.ID).Exist(new(Revocation))
		if err != nil {
			return tokens, keys, users, err
		}
		if has {
			continue
		}
		if _, err := db.GetEngine(ctx).Insert(&Revocation{
			OwnerID: ownerID, Kind: kind, CredentialID: c.ID, UserID: c.UserID, Fingerprint: c.Fingerprint, RevokedBy: doerID, RevokedUnix: now,
		}); err != nil {
			return tokens, keys, users, err
		}
		del := builder.Eq{"kind": kind, "credential_id": c.ID}
		if ownerID != 0 {
			del["owner_id"] = ownerID
		}
		if _, err := db.GetEngine(ctx).Where(del).Delete(new(Authorization)); err != nil {
			return tokens, keys, users, err
		}
		if kind == KindToken {
			tokens++
		} else {
			keys++
		}
		users[c.UserID]++
	}
	return tokens, keys, users, nil
}

// ListRevocations returns one page of the revocation rows of ownerID, of userID when not 0 and of kind when not
// empty, oldest first, and their total.
func ListRevocations(ctx context.Context, ownerID, userID int64, kind string, opts db.ListOptions) ([]*Revocation, int64, error) {
	cond := builder.Eq{"owner_id": ownerID}
	if userID != 0 {
		cond["user_id"] = userID
	}
	if kind != "" {
		cond["kind"] = kind
	}
	sess := db.GetEngine(ctx).Where(cond).Asc("id")
	db.SetSessionPagination(sess, &opts)
	var rows []*Revocation
	total, err := sess.FindAndCount(&rows)
	return rows, total, err
}

// findKeyByFingerprint finds a revocation of public key id by its fingerprint for one of ownerIDs; the key is read
// only when such an SSH key revocation exists.
func findKeyByFingerprint(ctx context.Context, ownerIDs []int64, id int64) (*Revocation, error) {
	exists, err := db.GetEngine(ctx).Where(builder.In("owner_id", ownerIDs).And(builder.Eq{"kind": KindSSHKey}, builder.Neq{"fingerprint": ""})).Exist(new(Revocation))
	if err != nil || !exists {
		return nil, err
	}
	var fp string
	if _, err := db.GetEngine(ctx).Table("public_key").Where("id = ?", id).Cols("fingerprint").Get(&fp); err != nil || fp == "" {
		return nil, err
	}
	return FindRevocation(ctx, ownerIDs, KindSSHKey, id, fp)
}

// ownerName is the name of the unit ownerID for messages: "the instance" or the organisation name.
func ownerName(ctx context.Context, ownerID int64) string {
	if ownerID == 0 {
		return "the instance"
	}
	var name string
	if has, err := db.GetEngine(ctx).Table("user").Where("id = ?", ownerID).Cols("name").Get(&name); err != nil || !has {
		return "this organisation"
	}
	return name
}
