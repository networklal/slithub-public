// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-GOV-02-006

// SlithubAuditType is one event type of the audit catalogue (contract S16 section 5)
type SlithubAuditType struct {
	Type     string `json:"type"`
	Category string `json:"category"`
	// enum: instance,group,project,user
	Scope   string   `json:"scope"`
	Views   []string `json:"views"`
	Message string   `json:"message"`
}
