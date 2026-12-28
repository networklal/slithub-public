// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-API-04-009

// SlithubOAuthScopes is a list of OAuth scopes: an application's scope list, or the scope catalogue
// (contract S20, BR-API-04-009, BR-API-04-028)
// swagger:model
type SlithubOAuthScopes struct {
	Scopes []string `json:"scopes"`
}
