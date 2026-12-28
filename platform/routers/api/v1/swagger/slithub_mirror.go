// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-03-029

import (
	api "gitea.dev/modules/structs"
)

// swagger:parameters slithubMirrorParameterBodies
type swaggerSlithubMirrorParameterBodies struct {
	// in:body
	SlithubMirrorHostKeyOption api.SlithubMirrorHostKeyOption
}
