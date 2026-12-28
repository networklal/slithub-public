// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyReadmeRenderMaxKiB is how much of a README is rendered (contract W18-REPO0407 D7, BR-REPO-04-008 Rule 2).
const KeyReadmeRenderMaxKiB = "readme.render_max_kib"

func init() {
	e := instanceLimit(KeyReadmeRenderMaxKiB, "KiB", "README rendering stops after this many KiB and links to the raw file; reference 500.", 500, 1, 8192)
	e.AdminOnly = true
	register(e)
}
