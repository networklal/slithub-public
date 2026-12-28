// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"bytes"
	"io"

	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	slithub_readme "gitea.dev/services/slithub/readme"
)

// ReadmeReader limits the README of the page to the render limit and tells the template when it was cut.
func ReadmeReader(ctx *context.Context, r io.Reader) io.Reader {
	limit := slithub_readme.Limit()
	head, truncated, err := slithub_readme.Head(r, limit)
	if err != nil {
		log.Error("slithub README head: %v", err)
	}
	if truncated {
		ctx.Data["SlithubReadmeTruncated"] = true
		ctx.Data["SlithubReadmeLimitKiB"] = limit / 1024
	}
	return bytes.NewReader(head)
}
