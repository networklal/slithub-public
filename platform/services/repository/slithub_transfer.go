// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-IAM-03-008, BR-ORG-02-027

import (
	"context"

	user_model "gitea.dev/models/user"
	slithub_repopolicy "gitea.dev/services/slithub/repopolicy"
)

// AcceptCheck is the request-specific destination policy run before any write in AcceptTransferOwnership.
type AcceptCheck func(ctx context.Context, recipient *user_model.User) error

var errNoAcceptCheck = slithub_repopolicy.ErrNoAcceptCheck
