// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !linux

package sizing

// measure on a non-Linux build: every measurement is "not measured" and the warning lists it (D7).
func measure(string) Measurements {
	return Measurements{CPU: notMeasured, MemoryBytes: notMeasured, DiskFree: notMeasured, IOPS: notMeasured}
}
