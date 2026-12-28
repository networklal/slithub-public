// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-04-003

import (
	api "gitea.dev/modules/structs"
)

// SlithubSecretAlert
// swagger:response SlithubSecretAlert
type swaggerResponseSlithubSecretAlert struct {
	// in:body
	Body api.SlithubSecretAlert `json:"body"`
}

// SlithubSecretAlertList
// swagger:response SlithubSecretAlertList
type swaggerResponseSlithubSecretAlertList struct {
	// in:body
	Body []api.SlithubSecretAlert `json:"body"`
}

// SlithubSecuritySettings
// swagger:response SlithubSecuritySettings
type swaggerResponseSlithubSecuritySettings struct {
	// in:body
	Body api.SlithubSecuritySettings `json:"body"`
}

// swagger:parameters slithubSecAlertParameterBodies
type swaggerSlithubSecAlertParameterBodies struct {
	// in:body
	SlithubCreateSecretAlertOption api.SlithubCreateSecretAlertOption
	// in:body
	SlithubEditSecretAlertOption api.SlithubEditSecretAlertOption
	// in:body
	SlithubEditSecuritySettingsOption api.SlithubEditSecuritySettingsOption
}
