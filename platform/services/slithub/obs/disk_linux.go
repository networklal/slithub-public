// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build linux

package obs

import "syscall"

// mib is one MiB in bytes (unit constant).
const mib = 1024 * 1024

// freeMiB reports the free MiB of the file system holding path (C5 4.5 disk_low).
func freeMiB(path string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize) / mib, true
}
