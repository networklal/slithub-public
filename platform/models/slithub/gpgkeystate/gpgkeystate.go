// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gpgkeystate stores GPG key revocations and the objects verified with a user's key
// (BR-REPO-06-027, contract W18-REPO06b D6, D9 and amendment 3).
package gpgkeystate

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/log"
	"gitea.dev/modules/timeutil"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"xorm.io/builder"
)

// Revocation is one revoked key: KeyID under the primary key PrimaryKeyID. The pair (P, P) revokes P and every
// subkey under it; the pair (P, S) revokes the subkey S only. A revocation never binds under another primary key.
type Revocation struct {
	ID           int64              `xorm:"pk autoincr"`
	PrimaryKeyID string             `xorm:"CHAR(16) UNIQUE(pair) NOT NULL"`
	KeyID        string             `xorm:"CHAR(16) UNIQUE(pair) NOT NULL"`
	OwnerID      int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	RevokedUnix  timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (Revocation) TableName() string { return "slithub_gpg_key_revocation" }

// VerifiedObject records that a commit or tag verified with a user's key, so it stays verified after removal.
type VerifiedObject struct {
	ID           int64              `xorm:"pk autoincr"`
	KeyID        string             `xorm:"CHAR(16) UNIQUE(key_object) NOT NULL"`
	PrimaryKeyID string             `xorm:"CHAR(16) NOT NULL"`
	OwnerID      int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	ObjectID     string             `xorm:"VARCHAR(64) UNIQUE(key_object) NOT NULL"`
	Fingerprint  string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Email        string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedUnix  timeutil.TimeStamp `xorm:"created NOT NULL DEFAULT 0"`
}

func (VerifiedObject) TableName() string { return "slithub_gpg_verified_object" }

func init() {
	db.RegisterModel(new(Revocation))
	db.RegisterModel(new(VerifiedObject))
	// the revocation stays with owner 0, so a stolen key registered later by anyone stays revoked
	erasure.RegisterActorColumn("slithub_gpg_key_revocation", "owner_id")
	erasure.RegisterCleaner("slithub_gpg_verified_object", DeleteVerifiedRows)
}

// Revocations reports which keys of the entity carry a revocation that verifies with the entity's own primary key.
func Revocations(e *openpgp.Entity) (primary bool, subkeyIDs []string) {
	for _, sig := range e.Revocations {
		if sig.SigType == packet.SigTypeKeyRevocation && e.PrimaryKey.VerifyRevocationSignature(sig) == nil {
			primary = true
		}
	}
	for _, sk := range e.Subkeys {
		for _, sig := range sk.Revocations {
			if sig.SigType == packet.SigTypeSubkeyRevocation && e.PrimaryKey.VerifySubkeyRevocationSignature(sig, sk.PublicKey) == nil {
				subkeyIDs = append(subkeyIDs, sk.PublicKey.KeyIdString())
				break
			}
		}
	}
	return primary, subkeyIDs
}

// Revoke inserts the missing pairs (primaryKeyID, keyID) and returns the key IDs it inserted.
func Revoke(ctx context.Context, ownerID int64, primaryKeyID string, keyIDs []string) (inserted []string, err error) {
	var rows []Revocation
	if err := db.GetEngine(ctx).Where("primary_key_id = ?", primaryKeyID).Find(&rows); err != nil {
		return nil, err
	}
	for _, keyID := range keyIDs {
		if slices.Contains(inserted, keyID) || slices.ContainsFunc(rows, func(r Revocation) bool { return r.KeyID == keyID }) {
			continue
		}
		if err := db.Insert(ctx, &Revocation{PrimaryKeyID: primaryKeyID, KeyID: keyID, OwnerID: ownerID, RevokedUnix: timeutil.TimeStampNow()}); err != nil {
			return nil, err
		}
		inserted = append(inserted, keyID)
	}
	return inserted, nil
}

// IsRevoked reports whether the primary key, or keyID under it, is revoked.
func IsRevoked(ctx context.Context, primaryKeyID, keyID string) (bool, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"primary_key_id": primaryKeyID}.And(builder.In("key_id", primaryKeyID, keyID))).Exist(new(Revocation))
}

// RevokedPrimaries returns those of ids whose primary key is revoked.
func RevokedPrimaries(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []Revocation
	if err := db.GetEngine(ctx).Where(builder.In("primary_key_id", ids)).And("primary_key_id = key_id").Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.KeyID] = true
	}
	return out, nil
}

// Record stores a verified object once. It never changes the caller's answer: inside a transaction it does nothing
// (a failed insert would abort it on PostgreSQL), and a write error, the unique key of a concurrent writer included,
// is only logged.
func Record(ctx context.Context, row VerifiedObject) {
	if db.InTransaction(ctx) {
		return
	}
	if old, err := Lookup(ctx, row.KeyID, row.ObjectID); err != nil || old != nil {
		if err != nil {
			log.Debug("gpgkeystate.Record: %v", err)
		}
		return
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error { return db.Insert(ctx, &row) }); err != nil {
		log.Debug("gpgkeystate.Record: %v", err)
	}
}

// Lookup returns the record of the object for the signing key ID, or nil.
func Lookup(ctx context.Context, keyID, objectID string) (*VerifiedObject, error) {
	row := new(VerifiedObject)
	has, err := db.GetEngine(ctx).Where("key_id = ? AND object_id = ?", keyID, objectID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// DeleteVerifiedRows deletes the records of an account (erasure: they hold an e-mail).
func DeleteVerifiedRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("owner_id = ?", userID).Delete(new(VerifiedObject))
}
