// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package keyusage stores the usage of an SSH key (authentication, signing or both) in the side table
// slithub_key_usage keyed by public_key.id, and the deploy-key sharing check (contract S25, BR-IAM-05-022,
// BR-IAM-05-023). A key without a row is used for both.
package keyusage

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/log"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Usage values; only UsageAuthentication and UsageSigning are stored.
const (
	UsageBoth           = "both"
	UsageAuthentication = "authentication"
	UsageSigning        = "signing"
)

// usageWidth mirrors the VARCHAR(16) of the usage column (A-50: a column width, not a limit).
const usageWidth = 16

// KeyUsage is a row of slithub_key_usage.
type KeyUsage struct {
	KeyID       int64              `xorm:"pk"`
	Usage       string             `xorm:"VARCHAR(16) NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (KeyUsage) TableName() string { return "slithub_key_usage" }

func init() {
	db.RegisterModel(new(KeyUsage))
}

// ErrDeployKeyInUse refuses a public key that is already a deploy key of another repository; it names nobody.
var ErrDeployKeyInUse = util.ErrorWrap(util.ErrAlreadyExist, "this key is already in use as a deploy key of another repository")

// Get returns the usage of a key; no row is UsageBoth.
func Get(ctx context.Context, keyID int64) (string, error) {
	row := &KeyUsage{}
	has, err := db.GetEngine(ctx).Where("key_id = ?", keyID).Get(row)
	if err != nil || !has {
		return UsageBoth, err
	}
	return row.Usage, nil
}

// GetMany returns the stored usages of the keys; a key without a row is absent (UsageBoth).
func GetMany(ctx context.Context, keyIDs []int64) (map[int64]string, error) {
	out := make(map[int64]string, len(keyIDs))
	if len(keyIDs) == 0 {
		return out, nil
	}
	var rows []KeyUsage
	if err := db.GetEngine(ctx).In("key_id", keyIDs).Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.KeyID] = r.Usage
	}
	return out, nil
}

// Set stores the usage of a new key; UsageBoth writes nothing.
func Set(ctx context.Context, keyID int64, usage string) error {
	if usage == UsageBoth || usage == "" {
		return nil
	}
	if len(usage) > usageWidth {
		return util.NewInvalidArgumentErrorf("key usage: %q is longer than the column", usage)
	}
	return db.Insert(ctx, &KeyUsage{KeyID: keyID, Usage: usage})
}

// MaySign is false only for a key limited to authentication; a read error is logged and allows (upstream behaviour).
func MaySign(ctx context.Context, keyID int64) bool {
	usage, err := Get(ctx, keyID)
	if err != nil {
		log.Error("slithub keyusage: read usage of key %d: %v", keyID, err)
		return true
	}
	return usage != UsageAuthentication
}

// DeleteRows deletes the rows of an account's keys (C2 cleaner slithub_key_usage).
func DeleteRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where(builder.In("key_id", builder.Select("id").From("public_key").Where(builder.Eq{"owner_id": userID}))).
		Delete(new(KeyUsage))
}

// DeleteOrphans deletes rows whose key no longer exists.
func DeleteOrphans(ctx context.Context) error {
	_, err := db.GetEngine(ctx).Where(builder.NotIn("key_id", builder.Select("id").From("public_key"))).Delete(new(KeyUsage))
	return err
}

// DeployKeyElsewhere reports whether the public key is a deploy key of a repository other than repoID.
func DeployKeyElsewhere(ctx context.Context, keyID, repoID int64) (bool, error) {
	return db.GetEngine(ctx).Table("deploy_key").Where(builder.Eq{"key_id": keyID}.And(builder.Neq{"repo_id": repoID})).Exist()
}
