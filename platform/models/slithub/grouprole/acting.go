// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/auditmeta"
)

// Acting is the service account that acts for userID in this request on something of ownerID, or nil: the request is
// not delegated, userID is not the member, or ownerID is the member's own namespace (BR-GOV-02-008, A-450). A right
// decided for the member holds only when the returned account has it too. Asked for the account itself it is nil.
func Acting(ctx context.Context, ownerID, userID int64) (*user_model.User, error) {
	d, ok := auditmeta.DelegateOf(ctx)
	if !ok || d.MemberID != userID || ownerID == d.MemberID {
		return nil, nil //nolint:nilnil // nil: nobody else to ask
	}
	return user_model.GetUserByID(ctx, d.ID)
}

// IsOwnerActing is IsOwner of doer and, in a delegated request, of the service account as well. IsOwner stays for
// the rules that ask about a person (two-factor, address).
func IsOwnerActing(ctx context.Context, doer *user_model.User, orgID int64) (bool, error) {
	owner, err := IsOwner(ctx, doer, orgID)
	if err != nil || !owner {
		return false, err
	}
	sa, err := Acting(ctx, orgID, doer.ID)
	if err != nil || sa == nil {
		return err == nil, err
	}
	return IsOwner(ctx, sa, orgID)
}
