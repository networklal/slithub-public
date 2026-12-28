// slithub: 0014
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: 0014

import (
	api "gitea.dev/modules/structs"
)

// SlithubSetting
// swagger:response SlithubSetting
type swaggerResponseSlithubSetting struct {
	// in:body
	Body api.SlithubSetting `json:"body"`
}

// SlithubSettingList
// swagger:response SlithubSettingList
type swaggerResponseSlithubSettingList struct {
	// in:body
	Body []api.SlithubSetting `json:"body"`
}

// SlithubSettingsDocument
// swagger:response SlithubSettingsDocument
type swaggerResponseSlithubSettingsDocument struct {
	// in:body
	Body api.SlithubSettingsDocument `json:"body"`
}

// SlithubSettingsApplyResult
// swagger:response SlithubSettingsApplyResult
type swaggerResponseSlithubSettingsApplyResult struct {
	// in:body
	Body api.SlithubSettingsApplyResult `json:"body"`
}

// swagger:parameters slithubParameterBodies
type swaggerSlithubParameterBodies struct {
	// in:body
	SlithubSettingValueOption api.SlithubSettingValueOption

	// in:body
	SlithubSettingsDocument api.SlithubSettingsDocument
}
