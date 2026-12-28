// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sshkey applies the SSH key rules of contract S25: a key's usage chosen at add, refusal of signing-only,
// short and compromised keys at every Git-over-SSH authentication, and the flags of the key list
// (BR-IAM-05-022, BR-IAM-05-042). Imported only by routers.
package sshkey

import (
	"context"
	"net/http"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/keyusage"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_sshkey_list "gitea.dev/modules/slithub/sshkey"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_credential "gitea.dev/services/slithub/credential"
)

// ActionKeyUsageSet records the usage chosen for a new key (R8: a credential change).
var ActionKeyUsageSet = audit_model.Define("key_usage_set", "Set the usage of SSH key {fingerprint}.")

// AddUserKey adds an SSH key with its usage (empty = both) through the S1 credential rules; a usage outside
// both, authentication and signing is refused; a failure rolls the key back (BR-IAM-05-022 Rule 2).
func AddUserKey(ctx context.Context, doer *user_model.User, ownerID int64, name, content string, expiresAt *time.Time, usage string) (*asymkey_model.PublicKey, error) {
	switch usage {
	case "":
		usage = keyusage.UsageBoth
	case keyusage.UsageBoth, keyusage.UsageAuthentication, keyusage.UsageSigning:
	default:
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "key usage: the usage must be authentication, signing or both")
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*asymkey_model.PublicKey, error) {
		key, err := slithub_credential.AddPublicKey(ctx, doer, ownerID, name, content, expiresAt)
		if err != nil || usage == keyusage.UsageBoth {
			return key, err
		}
		if err := keyusage.Set(ctx, key.ID, usage); err != nil {
			return nil, err
		}
		return key, slithub_audit.RecordTxWith(ctx, doer, ActionKeyUsageSet, audit.ScopeFromUserID(ctx, ownerID), nil,
			map[string]any{"key_id": key.ID, "fingerprint": key.Fingerprint, "usage": usage},
			map[string]any{"fingerprint": key.Fingerprint})
	})
}

// belowMinimum applies [ssh.minimum_key_sizes] to a stored key when MINIMUM_KEY_SIZE_CHECK is on: a type absent
// from the map, a key that does not parse, or a length below the minimum is below (BR-IAM-05-022 #4).
func belowMinimum(content string) (below bool, keyType string, minLen int) {
	if !setting.SSH.MinimumKeySizeCheck {
		return false, "", 0
	}
	keyType, length, err := asymkey_model.SSHNativeParsePublicKey(content)
	if err != nil {
		return true, "unknown", 0
	}
	minLen, found := setting.SSH.MinimumKeySizes[keyType]
	return !found || length < minLen, keyType, minLen
}

// RefuseAuth refuses a key at Git-over-SSH authentication, writing a 403 and returning true: a compromised key
// (D11), a key below the minimum length (D5) and a user key limited to signing (D3); principals are skipped.
func RefuseAuth(ctx slithub_credential.PrivateContext, key *asymkey_model.PublicKey) bool {
	if key.Type == asymkey_model.KeyTypePrincipal {
		return false
	}
	if slithub_sshkey_list.Compromised(key.Content) {
		ctx.PrivateUserErrorf(http.StatusForbidden, "SSH key %d is known to be compromised: delete it", key.ID)
		return true
	}
	if below, keyType, minLen := belowMinimum(key.Content); below {
		ctx.PrivateUserErrorf(http.StatusForbidden, "SSH key %d is below the minimum length for %s keys (%d bits): add a longer key", key.ID, keyType, minLen)
		return true
	}
	if key.Type != asymkey_model.KeyTypeUser {
		return false
	}
	usage, err := keyusage.Get(ctx, key.ID)
	if err != nil {
		ctx.PrivateInternalErrorf("Unable to read the usage of key %d: %v", key.ID, err)
		return true
	}
	if usage == keyusage.UsageSigning {
		ctx.PrivateUserErrorf(http.StatusForbidden, "SSH key %d is limited to signing and cannot be used for Git over SSH", key.ID)
		return true
	}
	return false
}

// KeyFlags are the labels of a key in the user's key list (D6).
type KeyFlags struct {
	Usage        string
	BelowMinimum bool
	Compromised  bool
}

// Flags returns the labels of the keys (one usage query); a read error leaves the usages at both.
func Flags(ctx context.Context, keys []*asymkey_model.PublicKey) map[int64]KeyFlags {
	ids := make([]int64, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.ID)
	}
	usages, err := keyusage.GetMany(ctx, ids)
	if err != nil {
		log.Error("slithub sshkey flags: reading key usages: %v", err)
		usages = map[int64]string{}
	}
	out := make(map[int64]KeyFlags, len(keys))
	for _, k := range keys {
		below, _, _ := belowMinimum(k.Content)
		out[k.ID] = KeyFlags{Usage: util.IfZero(usages[k.ID], keyusage.UsageBoth), BelowMinimum: below, Compromised: slithub_sshkey_list.Compromised(k.Content)}
	}
	return out
}
