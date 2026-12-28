// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package asymkey // slithub: BR-REPO-06-021

import (
	"context"

	asymkey_model "gitea.dev/models/asymkey"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
)

// verifyByPlatformKey answers only when the platform's own public key verifies the signature, whatever keys
// accounts registered: an account's row must not take a platform signature away.
func verifyByPlatformKey(ctx context.Context, c *git.Commit, committer *user_model.User) *asymkey_model.CommitVerification {
	sig, err := asymkey_model.ExtractSignature(c.Signature.Signature)
	if err != nil {
		return nil
	}
	keyID := asymkey_model.TryGetKeyIDFromSignature(sig)
	for _, s := range []*git.CommitSignSettings{getInstanceCommitSignSettings(git.SigningKeyFormatOpenPGP), getGitGlobalCommitSignSettings(git.SigningKeyFormatOpenPGP)} {
		if s == nil {
			continue
		}
		if v := verifyCommitSignByPublicText(ctx, s, sig, c.Signature.Payload, committer, keyID); v != nil && v.Verified {
			return v
		}
	}
	return nil
}
