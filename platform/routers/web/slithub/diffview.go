// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/services/context"
	slithub_diffview "gitea.dev/services/slithub/diffview"
)

// SetDiffFileByFile sets SlithubFileByFile from the file-by-file query value or the saved choice (BR-CR-02-005).
func SetDiffFileByFile(ctx *context.Context) {
	ctx.Data["SlithubFileByFile"] = slithub_diffview.Enabled(ctx, ctx.Doer, ctx.FormString("file-by-file"))
}
