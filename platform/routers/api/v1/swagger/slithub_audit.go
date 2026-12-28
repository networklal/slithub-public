// slithub: 0012
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: 0012

import (
	api "gitea.dev/modules/structs"
)

// AuditEventV1List
// swagger:response AuditEventV1List
type swaggerResponseAuditEventV1List struct {
	// in:body
	Body []api.AuditEventV1 `json:"body"`
}

// AuditVerifyReport
// swagger:response AuditVerifyReport
type swaggerResponseAuditVerifyReport struct {
	// in:body
	Body api.AuditVerifyReport `json:"body"`
}

// SlithubAuditStream
// swagger:response SlithubAuditStream
type swaggerResponseSlithubAuditStream struct {
	// in:body
	Body api.SlithubAuditStream `json:"body"`
}

// SlithubAuditStreamList
// swagger:response SlithubAuditStreamList
type swaggerResponseSlithubAuditStreamList struct {
	// in:body
	Body []api.SlithubAuditStream `json:"body"`
}

// swagger:parameters slithubAuditStreamParameterBodies
type swaggerSlithubAuditStreamParameterBodies struct {
	// in:body
	SlithubCreateAuditStreamOption api.SlithubCreateAuditStreamOption
	// in:body
	SlithubEditAuditStreamOption api.SlithubEditAuditStreamOption
}

// SlithubAlertList
// swagger:response SlithubAlertList
type swaggerResponseSlithubAlertList struct {
	// in:body
	Body []api.SlithubAlert `json:"body"`
}

// SlithubAuditTypeList
// swagger:response SlithubAuditTypeList
type swaggerSlithubAuditTypeList struct {
	// in:body
	Body []api.SlithubAuditType `json:"body"`
}
