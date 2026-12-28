// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Erasure entries (contract C2 section 3, S5 section 3).
const (
	KeyErasureSelfGraceDays   = "erasure.self_grace_days"
	KeyErasureRedactBatchSize = "erasure.redact_batch_size"
)

func init() {
	register(
		instanceLimit(KeyErasureSelfGraceDays, "days", "Days a self-service account deletion waits before it runs; 0 runs it at once (C2, BR-IAM-06-034).", 0, 0, 30),
		instanceLimit(KeyErasureRedactBatchSize, "events", "Number of audit events an erasure scans and rewrites per transaction while it holds the audit head lock (C2).", 500, 10, 10000),
	)
}
