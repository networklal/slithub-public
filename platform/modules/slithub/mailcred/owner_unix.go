// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !windows

package mailcred

import (
	"errors"
	"os"
	"syscall"
)

// chownLike gives path the uid and gid of ref (D12: environment-to-ini runs as root).
func chownLike(path, ref string) error {
	fi, err := os.Stat(ref)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no unix owner")
	}
	return os.Chown(path, int(st.Uid), int(st.Gid))
}
