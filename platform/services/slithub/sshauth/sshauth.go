// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sshauth applies the refusals of Git over SSH to the other ways an SSH key signs a user in (X20a).
package sshauth

import (
	"context"

	asymkey_model "gitea.dev/models/asymkey"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_signin "gitea.dev/services/slithub/signin"
	slithub_sshkey "gitea.dev/services/slithub/sshkey"
)

// RefusedMessage is all a refused caller reads; the reasons of the SSH path stay there.
const RefusedMessage = "this SSH key may not be used to sign in"

// verdict takes the place of the private (SSH) request context: only the boolean answer of a refusal counts.
type verdict struct{ context.Context }

func (verdict) PrivateUserErrorf(int, string, ...any) {}

func (verdict) PrivateInternalErrorf(format string, args ...any) { log.Error(format, args...) }

// Refused applies key expiry and lifetime (BR-ADMIN-01-023), compromised, minimum length and usage (BR-IAM-05-022)
// and idp_only.ssh_keys (BR-IAM-03-020) to a key that signs u in; a failed lookup refuses.
func Refused(ctx context.Context, key *asymkey_model.PublicKey, u *user_model.User) bool {
	v := verdict{ctx}
	return slithub_credential.RefuseKey(v, key) || slithub_sshkey.RefuseAuth(v, key) || slithub_signin.RefuseServKey(v, key, u)
}
