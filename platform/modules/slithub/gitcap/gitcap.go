// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gitcap reads the output of a Git command up to a cap (LR-94).
package gitcap

import (
	"bytes"
	"context"
	"errors"

	"gitea.dev/modules/git/gitcmd"
)

// ErrOutputTooLarge is returned by Output when Git writes more than the cap.
var ErrOutputTooLarge = errors.New("git output is too large")

// cappedBuffer must not embed bytes.Buffer: its ReadFrom would go past Write.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int64
	over bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len())+int64(len(p)) > b.max {
		b.over = true
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }

// Output is RunStdBytes holding at most maxBytes of output; more is an error.
func Output(ctx context.Context, c *gitcmd.Command, maxBytes int64) ([]byte, error) {
	out := &cappedBuffer{max: maxBytes}
	err := c.WithParentCallerInfo().WithStdoutBuffer(out).RunWithStderr(ctx)
	if out.over {
		return nil, ErrOutputTooLarge
	}
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
