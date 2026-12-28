// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !linux

package obs

// freeMiB reports no value on platforms without Statfs (C5 4.5: other platforms report no value).
func freeMiB(string) (int64, bool) { return 0, false }
