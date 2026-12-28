// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ORG-04-018

import (
	api "gitea.dev/modules/structs"
)

// SlithubIPAllowEntry
// swagger:response SlithubIPAllowEntry
type swaggerResponseSlithubIPAllowEntry struct {
	// in:body
	Body api.SlithubIPAllowEntry `json:"body"`
}

// SlithubIPAllowEntryList
// swagger:response SlithubIPAllowEntryList
type swaggerResponseSlithubIPAllowEntryList struct {
	// in:body
	Body []api.SlithubIPAllowEntry `json:"body"`
}

// SlithubIPAllowCheck
// swagger:response SlithubIPAllowCheck
type swaggerResponseSlithubIPAllowCheck struct {
	// in:body
	Body api.SlithubIPAllowCheck `json:"body"`
}

// swagger:parameters slithubIPAllowParameterBodies
type swaggerSlithubIPAllowParameterBodies struct {
	// in:body
	SlithubIPAllowOption api.SlithubIPAllowOption
	// in:body
	SlithubIPAllowCheckOption api.SlithubIPAllowCheckOption
}
