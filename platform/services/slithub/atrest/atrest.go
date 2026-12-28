// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package atrest reports the operator's encryption-at-rest attestation (C3, NFR-014, AR-05).
// Writes go through services/slithub/setting (F3), which checks permission and audits.
package atrest

import (
	"context"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
)

const (
	ValueUnattested = "unattested"
	ValueNone       = "none"
)

var warningTexts = map[string]map[string]string{
	registry.KeyStorageDiskEncryption: {
		ValueUnattested: "storage.disk_encryption is unattested: encryption at rest of the database and data volumes is not confirmed (AR-05)",
		ValueNone:       "storage.disk_encryption is none: the database and data volumes are not encrypted at rest (AR-05)",
	},
	registry.KeyStorageBackupEncryption: {
		ValueUnattested: "storage.backup_encryption is unattested: encryption of the off-disk backup copy is not confirmed (AR-05)",
		ValueNone:       "storage.backup_encryption is none: the off-disk backup copy is not encrypted (AR-05)",
	},
}

// Status resolves both entries at each call (R9).
func Status(ctx context.Context) *structs.SlithubEncryptionAtRest {
	res := &structs.SlithubEncryptionAtRest{Attested: true, Items: []*structs.SlithubAtRestItem{}, Warnings: []string{}}
	for _, key := range []string{registry.KeyStorageBackupEncryption, registry.KeyStorageDiskEncryption} {
		eff := registry.Resolve(key, registry.Scope{Kind: registry.ScopeInstance})
		v, _ := eff.Value.(string)
		item := &structs.SlithubAtRestItem{Key: key, Value: v}
		if eff.Row != nil {
			item.AttestedBy = eff.Row.UpdatedBy
			t := time.Unix(eff.Row.UpdatedUnix, 0).UTC()
			item.AttestedAt = &t
			if eff.Row.UpdatedBy > 0 {
				if u, err := user_model.GetUserByID(ctx, eff.Row.UpdatedBy); err == nil {
					item.AttestedByName = u.Name
				}
			}
		}
		res.Items = append(res.Items, item)
		if v != "bitlocker" && v != "luks" {
			res.Attested = false
		}
		if w, ok := warningTexts[key][v]; ok {
			res.Warnings = append(res.Warnings, w)
		}
	}
	return res
}

// StartCheck logs the attestation at start; it never fails (C3 section 2, AR-02).
func StartCheck(ctx context.Context) error {
	s := Status(ctx)
	for _, w := range s.Warnings {
		log.Warn("slithub at-rest: %s", w)
	}
	if len(s.Warnings) == 0 {
		vals := map[string]string{}
		for _, it := range s.Items {
			vals[it.Key] = it.Value
		}
		log.Info("slithub at-rest: attested storage.disk_encryption=%s storage.backup_encryption=%s", vals[registry.KeyStorageDiskEncryption], vals[registry.KeyStorageBackupEncryption])
	}
	return nil
}
