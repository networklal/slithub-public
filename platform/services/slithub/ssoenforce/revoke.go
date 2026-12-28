// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"net/http"

	asymkey_model "gitea.dev/models/asymkey"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
)

// RevokedMessage answers a credential revoked at instance scope (contract S41 4.4, BR-IAM-06-029).
const RevokedMessage = "sso: rule sso_revoked: this credential was revoked by an administrator and cannot be used"

var instanceOnly = []int64{0}

// RevokedToken reports whether the request's access token is revoked at instance scope; a lookup error answers
// true (fail closed).
func RevokedToken(ctx context.Context, data map[string]any) bool {
	id := tokenscope.CredentialTokenID(data)
	if id == 0 {
		return false
	}
	revoked, err := slithub_ssoenforce_model.IsRevoked(ctx, instanceOnly, slithub_ssoenforce_model.KindToken, id, "")
	if err != nil {
		log.Error("ssoenforce revoked token %d: %v", id, err)
		return true
	}
	return revoked
}

// RevokedKey reports whether a user SSH key is revoked at instance scope, by ID or fingerprint; deploy keys never
// are; a lookup error answers true (fail closed).
func RevokedKey(ctx context.Context, key *asymkey_model.PublicKey) bool {
	if key == nil || key.Type == asymkey_model.KeyTypeDeploy {
		return false
	}
	revoked, err := slithub_ssoenforce_model.IsRevoked(ctx, instanceOnly, slithub_ssoenforce_model.KindSSHKey, key.ID, key.Fingerprint)
	if err != nil {
		log.Error("ssoenforce revoked key %d: %v", key.ID, err)
		return true
	}
	return revoked
}

// refuseRevoked refuses the request credential when it is revoked for the resource's owner or an ancestor of it;
// a request without a token or SSH key answers nil; a lookup error refuses.
func refuseRevoked(ctx context.Context, r Request) *Refusal {
	kind, id, fp := slithub_ssoenforce_model.KindToken, tokenscope.CredentialTokenID(r.Data), ""
	if id == 0 {
		if r.SSHKeyID == 0 {
			return nil
		}
		kind, id, fp = slithub_ssoenforce_model.KindSSHKey, r.SSHKeyID, r.SSHFingerprint
	}
	owners := append([]int64{r.OwnerID}, grouptree.Ancestors(r.OwnerID)...)
	rev, err := slithub_ssoenforce_model.FindRevocation(ctx, owners, kind, id, fp)
	if err != nil {
		log.Error("ssoenforce revocation of %s %d on %d: %v", kind, id, r.OwnerID, err)
		return &Refusal{Code: http.StatusForbidden, Message: "sso: rule sso_revoked: the revocations of " + UnitName(ctx, r.OwnerID) + " could not be checked"}
	}
	if rev == nil {
		return nil
	}
	return &Refusal{Code: http.StatusForbidden, Message: "sso: rule sso_revoked: this credential was revoked for " + UnitName(ctx, rev.OwnerID) + " and cannot be authorized again"}
}
