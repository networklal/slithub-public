// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ADMIN-06-007

import (
	api "gitea.dev/modules/structs"
)

// SlithubBackupSettings
// swagger:response SlithubBackupSettings
type swaggerResponseSlithubBackupSettings struct {
	// in:body
	Body api.SlithubBackupSettings `json:"body"`
}

// SlithubBackupRun
// swagger:response SlithubBackupRun
type swaggerResponseSlithubBackupRun struct {
	// in:body
	Body api.SlithubBackupRun `json:"body"`
}

// SlithubBackupRunList
// swagger:response SlithubBackupRunList
type swaggerResponseSlithubBackupRunList struct {
	// in:body
	Body []api.SlithubBackupRun `json:"body"`
}

// swagger:parameters slithubBackupParameterBodies
type swaggerSlithubBackupParameterBodies struct {
	// in:body
	SlithubBackupSettingsOption api.SlithubBackupSettingsOption
}
