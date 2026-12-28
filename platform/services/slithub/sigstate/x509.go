// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sigstate

import (
	"context"
	"slices"
	"strings"

	asymkey_model "gitea.dev/models/asymkey"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/sigdetail"
	"gitea.dev/services/slithub/x509sig"
)

// verifyX509 is a variable so a test can supply the certificate's answer.
var verifyX509 = x509sig.Verify

// checkX509 is the whole answer for an S/MIME signature: the certificate, then the identity rule of GPG and SSH,
// which needs the database that x509sig does not reach (contract W18-REPO06b D2 step 1, D8).
func checkX509(ctx context.Context, c *git.Commit, committer *user_model.User) *asymkey_model.CommitVerification {
	v := &asymkey_model.CommitVerification{CommittingUser: committer}
	if committer == nil {
		v.CommittingUser = &user_model.User{Name: c.Committer.Name, Email: c.Committer.Email}
	}
	res, err := verifyX509([]byte(c.Signature.Payload), c.Signature.Signature)
	v.SlithubDetails = &sigdetail.Details{Type: sigdetail.TypeX509, Fingerprint: res.Fingerprint, Signer: res.CommonName}
	if err != nil {
		log.Debug("sigstate: X.509: %v", err)
		v.Reason = res.Reason
		return v
	}
	email := c.Committer.Email
	if !slices.ContainsFunc(res.Emails, func(e string) bool { return strings.EqualFold(e, email) }) {
		v.Reason = "slithub.x509.email_mismatch"
		return v
	}
	account, err := user_model.GetUserByEmail(ctx, email)
	switch {
	case user_model.IsErrUserNotExist(err) || (err == nil && committer != nil && committer.ID > 0 && committer.ID != account.ID):
		v.Reason = "slithub.x509.no_account"
	case err != nil:
		log.Error("sigstate: GetUserByEmail: %v", err)
		v.Reason = "gpg.error.no_committer_account"
	default:
		v.Verified, v.SigningUser, v.SigningEmail, v.Reason = true, account, email, account.Name+" / "+res.Fingerprint
		v.SlithubDetails.Signer = account.Name
	}
	return v
}
