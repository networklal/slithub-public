// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Audit stream entries (contract C4 section 3, S9 section 3).
const (
	KeyStreamPollSeconds        = "stream.poll_seconds"
	KeyStreamBatchMaxEvents     = "stream.batch_max_events"
	KeyStreamBatchMaxBytes      = "stream.batch_max_bytes"
	KeyStreamTimeoutSeconds     = "stream.timeout_seconds"
	KeyStreamRetryBaseSeconds   = "stream.retry_base_seconds"
	KeyStreamRetryMaxSeconds    = "stream.retry_max_seconds"
	KeyStreamPauseAfterFailures = "stream.pause_after_failures"
	KeyStreamPauseBufferHours   = "stream.pause_buffer_hours"
	KeyStreamMaxReceivers       = "stream.max_receivers"
)

func init() {
	register(
		instanceLimit(KeyStreamPollSeconds, "seconds", "Interval at which the audit stream worker looks for receivers that are due (C4, BR-GOV-02-021).", 5, 1, 3600),
		instanceLimit(KeyStreamBatchMaxEvents, "events", "Most audit events in one stream delivery (C4).", 100, 1, 1000),
		instanceLimit(KeyStreamBatchMaxBytes, "bytes", "Most body bytes of one stream delivery; a single larger event is sent alone (C4).", 1048576, 1024, 16777216),
		instanceLimit(KeyStreamTimeoutSeconds, "seconds", "HTTP client timeout of one stream delivery (C4).", 10, 1, 120),
		instanceLimit(KeyStreamRetryBaseSeconds, "seconds", "Delay before the first retry of a failed stream delivery; it doubles per failure (C4 D5).", 10, 1, 3600),
		instanceLimit(KeyStreamRetryMaxSeconds, "seconds", "Longest delay between retries of a failed stream delivery (C4 D5).", 3600, 1, 86400),
		instanceLimit(KeyStreamPauseAfterFailures, "failures", "Consecutive failed deliveries after which a stream receiver is paused with a notice (C4 D6, BR-ADMIN-07-004).", 20, 1, 1000),
		instanceLimit(KeyStreamPauseBufferHours, "hours", "Age after which events a paused receiver has not received are skipped (C4 D7).", 168, 1, 8760),
		instanceLimit(KeyStreamMaxReceivers, "receivers", "Most audit stream receivers per scope: the instance or one group (C4 D12).", 5, 0, 100),
	)
}
