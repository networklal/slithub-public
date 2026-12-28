// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sigstate

import (
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/sigdetail"

	"github.com/stretchr/testify/assert"
)

func TestDetails(t *testing.T) {
	c := &git.Commit{Signature: &git.CommitSignature{Signature: "not an armor"}}
	signed := &asymkey_model.CommitVerification{Verified: true, SigningUser: &user_model.User{Name: "u"}, SigningSSHKey: &asymkey_model.PublicKey{Fingerprint: "SHA256:x"}}
	assert.Equal(t, &sigdetail.Details{Type: sigdetail.TypeSSH, Fingerprint: "SHA256:x", Signer: "u"}, details(c, signed, sigdetail.TypeSSH, ""))
	assert.Equal(t, &sigdetail.Details{Type: sigdetail.TypeGPG, Fingerprint: "AB", Signer: "u"}, details(c, signed, sigdetail.TypeGPG, "AB"), "the fingerprint of a record")
	assert.Equal(t, &sigdetail.Details{Type: sigdetail.TypeGPG}, details(c, &asymkey_model.CommitVerification{}, sigdetail.TypeGPG, ""), "an unreadable signature")
}
