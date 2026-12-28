// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-API-04-001

import (
	api "gitea.dev/modules/structs"
)

// SlithubApp
// swagger:response SlithubApp
type swaggerResponseSlithubApp struct {
	// in:body
	Body api.SlithubApp `json:"body"`
}

// SlithubAppList
// swagger:response SlithubAppList
type swaggerResponseSlithubAppList struct {
	// in:body
	Body []api.SlithubApp `json:"body"`
}

// SlithubAppInstallation
// swagger:response SlithubAppInstallation
type swaggerResponseSlithubAppInstallation struct {
	// in:body
	Body api.SlithubAppInstallation `json:"body"`
}

// SlithubAppInstallationList
// swagger:response SlithubAppInstallationList
type swaggerResponseSlithubAppInstallationList struct {
	// in:body
	Body []api.SlithubAppInstallation `json:"body"`
}

// SlithubAppInstallRequest
// swagger:response SlithubAppInstallRequest
type swaggerResponseSlithubAppInstallRequest struct {
	// in:body
	Body api.SlithubAppInstallRequest `json:"body"`
}

// SlithubAppInstallRequestList
// swagger:response SlithubAppInstallRequestList
type swaggerResponseSlithubAppInstallRequestList struct {
	// in:body
	Body []api.SlithubAppInstallRequest `json:"body"`
}

// SlithubAppKeyCreated
// swagger:response SlithubAppKeyCreated
type swaggerResponseSlithubAppKeyCreated struct {
	// in:body
	Body api.SlithubAppKeyCreated `json:"body"`
}

// SlithubAppKeyList
// swagger:response SlithubAppKeyList
type swaggerResponseSlithubAppKeyList struct {
	// in:body
	Body []api.SlithubAppKey `json:"body"`
}

// SlithubAppToken
// swagger:response SlithubAppToken
type swaggerResponseSlithubAppToken struct {
	// in:body
	Body api.SlithubAppToken `json:"body"`
}

// SlithubAppDeliveryList
// swagger:response SlithubAppDeliveryList
type swaggerResponseSlithubAppDeliveryList struct {
	// in:body
	Body []api.SlithubAppDelivery `json:"body"`
}

// swagger:parameters slithubAppsParameterBodies
type swaggerSlithubAppsParameterBodies struct {
	// in:body
	CreateSlithubAppOption api.CreateSlithubAppOption

	// in:body
	EditSlithubAppOption api.EditSlithubAppOption

	// in:body
	CreateSlithubInstallationOption api.CreateSlithubInstallationOption

	// in:body
	CreateSlithubAppTokenOption api.CreateSlithubAppTokenOption
}
