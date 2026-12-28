// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gpgkey adds GPG keys and records their revocation: a user revokes a key by uploading it with a valid
// revocation signature (BR-REPO-06-027, contract W18-REPO06b D5 and amendment 7).
package gpgkey

import (
	"context"
	"fmt"
	"slices"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/gpgkeystate"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// ActionRevoke is recorded once for each revoked key ID.
var ActionRevoke = audit_model.Define("gpg_key_revoke", "Revoked GPG key {gpg_key_id}.")

// MaxContentBytes bounds an uploaded key text: every commit view and push check parses the stored text again, and
// each revoked subkey in it writes a row and an audit event.
const MaxContentBytes = 256 << 10

// Outcome says what Add did.
type Outcome int

const (
	Added          Outcome = iota // new keys were stored
	KeyRevoked                    // a registered primary key was revoked
	SubkeysRevoked                // only subkeys of registered keys were revoked
)

// revocation is what one entity of the uploaded text revokes.
type revocation struct {
	entity  *openpgp.Entity
	primary bool
	keyIDs  []string // the pairs to store under the entity's primary key
}

func revocationOf(e *openpgp.Entity) revocation {
	primary, subkeys := gpgkeystate.Revocations(e)
	if primary {
		subkeys = []string{e.PrimaryKey.KeyIdString()}
	}
	return revocation{entity: e, primary: primary, keyIDs: subkeys}
}

// Add replaces asymkey_model.AddGPGKey on every upload path. A copy of the owner's registered keys that carries a new
// or a primary revocation records it and changes no key row; every other text is added as before, and a revocation in
// it is recorded in the same transaction.
func Add(ctx context.Context, doer, owner *user_model.User, content, token, signature string) (keys []*asymkey_model.GPGKey, outcome Outcome, err error) {
	if len(content) > MaxContentBytes {
		return nil, Added, asymkey_model.ErrGPGKeyParsing{ParseError: fmt.Errorf("the key is larger than %d KiB", MaxContentBytes>>10)}
	}
	list, err := asymkey_model.CheckArmoredGPGKeyString(content)
	if err != nil {
		return nil, Added, err
	}
	revocations := make([]revocation, len(list))
	for i, e := range list {
		revocations[i] = revocationOf(e)
	}

	err = db.WithTx(ctx, func(ctx context.Context) error {
		stored, result, err := revokeStored(ctx, doer, owner, revocations)
		if err != nil || stored != nil {
			keys, outcome = stored, result
			return err
		}
		if keys, err = asymkey_model.AddGPGKey(ctx, owner.ID, content, token, signature); err != nil {
			return err
		}
		for _, k := range keys { // slithub: BR-GOV-02-001
			if err := slithub_audit.RecordTxWith(ctx, doer, audit_model.UserKeyGPGAdd, audit.ScopeFromUser(owner), nil, // slithub: BR-GOV-02-001
				map[string]any{"gpg_key_id": k.KeyID}, map[string]any{"gpg_key_id": k.KeyID}); err != nil { // slithub: BR-GOV-02-001
				return err // slithub: BR-GOV-02-001
			} // slithub: BR-GOV-02-001
		} // slithub: BR-GOV-02-001
		for _, r := range revocations {
			id := r.entity.PrimaryKey.KeyIdString()
			if slices.ContainsFunc(keys, func(k *asymkey_model.GPGKey) bool { return k.KeyID == id }) {
				if _, err := record(ctx, doer, owner, id, r.keyIDs); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, Added, err
	}
	return keys, outcome, nil
}

// revokeStored is the revocation path: it returns no keys when the text is not one (the base add then decides).
func revokeStored(ctx context.Context, doer, owner *user_model.User, revocations []revocation) ([]*asymkey_model.GPGKey, Outcome, error) {
	var keys []*asymkey_model.GPGKey
	outcome, news := SubkeysRevoked, false
	for _, r := range revocations {
		if len(r.keyIDs) == 0 {
			return nil, Added, nil
		}
		id := r.entity.PrimaryKey.KeyIdString()
		content, err := asymkey_model.Base64EncPubKey(r.entity.PrimaryKey)
		if err != nil {
			return nil, Added, err
		}
		rows, err := db.Find[asymkey_model.GPGKey](ctx, asymkey_model.FindGPGKeyOptions{ListOptions: db.ListOptionsAll, OwnerID: owner.ID, KeyID: id})
		if err != nil {
			return nil, Added, err
		}
		at := slices.IndexFunc(rows, func(k *asymkey_model.GPGKey) bool { return k.Content == content })
		if at < 0 {
			return nil, Added, nil
		}
		if !slices.ContainsFunc(keys, func(k *asymkey_model.GPGKey) bool { return k.KeyID == id }) {
			keys = append(keys, rows[at])
		}
		if r.primary {
			outcome, news = KeyRevoked, true
		}
	}
	// record inserts only missing pairs, so a copy with nothing new writes nothing
	for _, r := range revocations {
		inserted, err := record(ctx, doer, owner, r.entity.PrimaryKey.KeyIdString(), r.keyIDs)
		if err != nil {
			return nil, Added, err
		}
		news = news || inserted > 0
	}
	if !news {
		return nil, Added, nil
	}
	return keys, outcome, asymkey_model.GPGKeyList(keys).LoadSubKeys(ctx)
}

// record stores the missing pairs and one audit event for each (inside the caller's transaction).
func record(ctx context.Context, doer, owner *user_model.User, primaryKeyID string, keyIDs []string) (int, error) {
	inserted, err := gpgkeystate.Revoke(ctx, owner.ID, primaryKeyID, keyIDs)
	if err != nil {
		return 0, err
	}
	for _, id := range inserted {
		if err := slithub_audit.RecordTxWith(ctx, doer, ActionRevoke, audit.ScopeFromUser(owner), nil, nil, map[string]any{"gpg_key_id": id}); err != nil {
			return 0, err
		}
	}
	return len(inserted), nil
}

// RevokedIDs returns the revoked primary key IDs among keys, for the label of the settings page; verification does
// not use it, so a failed read only loses the label.
func RevokedIDs(ctx context.Context, keys []*asymkey_model.GPGKey) map[string]bool {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.KeyID
	}
	revoked, err := gpgkeystate.RevokedPrimaries(ctx, ids)
	if err != nil {
		log.Error("gpgkey.RevokedIDs: %v", err)
	}
	return revoked
}
