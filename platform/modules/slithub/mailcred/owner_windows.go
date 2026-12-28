// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build windows

package mailcred

// chownLike is a no-op on Windows, which has no uid and gid.
func chownLike(_, _ string) error { return nil }
