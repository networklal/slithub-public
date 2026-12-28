// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

// SetOwnerQueryChunk lowers ownerQueryChunk for the external tests (they import models/repo, which would cycle here).
func SetOwnerQueryChunk(n int) (reset func()) {
	old := ownerQueryChunk
	ownerQueryChunk = n
	return func() { ownerQueryChunk = old }
}

// SetOwnerChunkHook records the IDs of each owner read for the external tests.
func SetOwnerChunkHook(f func(ids []int64)) (reset func()) {
	onOwnerChunk = f
	return func() { onOwnerChunk = nil }
}
