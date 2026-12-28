// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn

// Exported for the external tests of contract X13 4.12.
var (
	CheckTimeoutFor = checkTimeout
	RepeatRequest   = repeatRequest
)

const UserBaseSizeLimit = userBaseSizeLimit
