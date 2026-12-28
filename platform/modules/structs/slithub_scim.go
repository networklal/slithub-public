// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-03-015

import "encoding/json"

// SCIM bodies of contract S24 (RFC 7643 attribute names, camelCase, D6).

// SlithubSCIMName is the name attribute of a SCIM User.
type SlithubSCIMName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// SlithubSCIMEmail is one e-mail of a SCIM User.
type SlithubSCIMEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// SlithubSCIMMeta is the meta attribute of a SCIM resource.
type SlithubSCIMMeta struct {
	ResourceType string `json:"resourceType"`
	Location     string `json:"location,omitempty"`
}

// SlithubSCIMUser is a SCIM User resource.
type SlithubSCIMUser struct {
	Schemas     []string           `json:"schemas"`
	ID          string             `json:"id,omitempty"`
	ExternalID  string             `json:"externalId,omitempty"`
	UserName    string             `json:"userName"`
	DisplayName string             `json:"displayName,omitempty"`
	Name        *SlithubSCIMName   `json:"name,omitempty"`
	Emails      []SlithubSCIMEmail `json:"emails,omitempty"`
	// absent in a request means true
	Active *bool            `json:"active,omitempty"`
	Meta   *SlithubSCIMMeta `json:"meta,omitempty"`
}

// SlithubSCIMMember is one member of a SCIM Group.
type SlithubSCIMMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

// SlithubSCIMGroup is a SCIM Group resource; displayName is <org>/<team>.
type SlithubSCIMGroup struct {
	Schemas     []string            `json:"schemas"`
	ID          string              `json:"id,omitempty"`
	ExternalID  string              `json:"externalId,omitempty"`
	DisplayName string              `json:"displayName"`
	Members     []SlithubSCIMMember `json:"members"`
	Meta        *SlithubSCIMMeta    `json:"meta,omitempty"`
}

// SlithubSCIMPatchOp is one operation of a SCIM PATCH.
type SlithubSCIMPatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// SlithubSCIMPatchRequest is a SCIM PATCH body.
type SlithubSCIMPatchRequest struct {
	Schemas    []string             `json:"schemas"`
	Operations []SlithubSCIMPatchOp `json:"Operations"`
}

// SlithubSCIMListResponse is a SCIM ListResponse; Resources holds Users or Groups.
type SlithubSCIMListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int64    `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// SlithubSCIMError is the RFC 7644 3.12 error body.
type SlithubSCIMError struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
}

// SlithubSCIMSupported is a {"supported": bool} attribute of the service provider configuration.
type SlithubSCIMSupported struct {
	Supported bool `json:"supported"`
}

// SlithubSCIMFilterConfig is the filter attribute of the service provider configuration.
type SlithubSCIMFilterConfig struct {
	Supported  bool  `json:"supported"`
	MaxResults int64 `json:"maxResults"`
}

// SlithubSCIMBulkConfig is the bulk attribute of the service provider configuration.
type SlithubSCIMBulkConfig struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

// SlithubSCIMAuthScheme is one authentication scheme of the service provider configuration.
type SlithubSCIMAuthScheme struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Primary     bool   `json:"primary"`
}

// SlithubSCIMServiceProviderConfig is the RFC 7643 section 5 service provider configuration.
type SlithubSCIMServiceProviderConfig struct {
	Schemas               []string                `json:"schemas"`
	Patch                 SlithubSCIMSupported    `json:"patch"`
	Bulk                  SlithubSCIMBulkConfig   `json:"bulk"`
	Filter                SlithubSCIMFilterConfig `json:"filter"`
	ChangePassword        SlithubSCIMSupported    `json:"changePassword"`
	Sort                  SlithubSCIMSupported    `json:"sort"`
	Etag                  SlithubSCIMSupported    `json:"etag"`
	AuthenticationSchemes []SlithubSCIMAuthScheme `json:"authenticationSchemes"`
}

// SlithubSCIMResourceType is one RFC 7643 section 6 resource type.
type SlithubSCIMResourceType struct {
	Schemas  []string `json:"schemas"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Endpoint string   `json:"endpoint"`
	Schema   string   `json:"schema"`
}
