// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Bounds of an import of scan results (contract W18-CR02c 4.2, BR-CR-02-019).
const (
	KeyScanMaxSARIFMB = "scan.max_sarif_mb"
	KeyScanMaxResults = "scan.max_results"
)

func init() {
	register(adminLimit(KeyScanMaxSARIFMB, "MiB", "Largest scan result file (SARIF) one import accepts.", 10, 1, 100))
	register(adminLimit(KeyScanMaxResults, "findings", "Scan findings stored for one commit, all tools together; an import above it is refused.", 5000, 1, 25000))
}
