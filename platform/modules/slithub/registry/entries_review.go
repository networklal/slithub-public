// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyReviewMaxRangeLines is the longest line range of a review comment or suggestion (contract W18-CR03a D4).
const KeyReviewMaxRangeLines = "review.max_range_lines"

func init() {
	register(adminLimit(KeyReviewMaxRangeLines, "lines",
		"Longest line range of a review comment or suggestion; reference 201 (100 lines above and below the commented line). A page shows up to 5000 bytes per line of each suggestion range.",
		201, 1, 10000))
}
