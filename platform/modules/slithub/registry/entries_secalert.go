// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeySecretAlertsPushMax bounds the secret alerts one push stores (contract S37 section 3, BR-IAM-04-003).
const KeySecretAlertsPushMax = "secret_alerts.push_max"

func init() {
	register(adminLimit(KeySecretAlertsPushMax, "alerts", "Secret alerts stored per push; further findings of the push are logged as skipped.", 100, 1, 10000))
}
