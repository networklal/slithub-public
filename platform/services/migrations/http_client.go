// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"net/http"
	"sync"

	"gitea.dev/modules/egress"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress" // slithub: 0004
)

// getMigrationHTTPClient returns the shared migration client, so downloads from one host reuse its connections
var getMigrationHTTPClient = sync.OnceValue(newMigrationHTTPClient)

// newMigrationHTTPClient returns a HTTP client for migration
func newMigrationHTTPClient() *http.Client {
	return &http.Client{Transport: NewMigrationHTTPTransport(slithub_egress.DestMigration)} // slithub: 0004
}

// NewMigrationHTTPTransport returns a HTTP transport for migration, enforcing the migration policy on its direct dials.
func NewMigrationHTTPTransport(dest slithub_egress.Destination) *http.Transport { // slithub: 0004
	t := egress.NewMigrationPolicy(dest).NewHTTPTransport()                 // slithub: 0004
	t.TLSClientConfig.InsecureSkipVerify = setting.Migrations.SkipTLSVerify // slithub: BR-ADMIN-08-001 keeps the trusted CAs
	return t
}
