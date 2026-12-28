// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pulldraft decides who may mark a change request as a draft or as ready (BR-CR-01-010, W18-CR01a D9).
// It imports models and modules only, so services/issue may import it.
package pulldraft

import (
	"context"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
)

// ErrConvertDenied is the refusal of a conversion by someone else than the author or a repository administrator.
var ErrConvertDenied = util.NewPermissionDeniedErrorf("only the author or a repository administrator can convert a change request to or from draft")

// CheckConvert refuses a title change of a change request that adds or removes the draft prefix, unless doer is
// the author or a repository administrator. issue.Repo must be loaded.
func CheckConvert(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, oldTitle, newTitle string) error {
	if !issue.IsPull || issues_model.HasWorkInProgressPrefix(oldTitle) == issues_model.HasWorkInProgressPrefix(newTitle) {
		return nil
	}
	if doer == nil {
		return ErrConvertDenied
	}
	if issue.IsPoster(doer.ID) {
		return nil
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, issue.Repo, doer)
	if err != nil {
		return err
	}
	if !perm.IsAdmin() {
		return ErrConvertDenied
	}
	return nil
}
