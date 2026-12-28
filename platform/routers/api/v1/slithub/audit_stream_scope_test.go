// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditStreamRoutesScope (X8-06, X8-29 part B): the org stream routes refuse a token without the
// organisation scope and a public-only token; the admin stream routes refuse a token without the admin scope.
func TestAuditStreamRoutesScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	r := apiv1.Routes()

	readUser := newToken(t, 2, auth_model.AccessTokenScopeReadUser)
	publicOnly := newToken(t, 2, publicOnlyWriteOrg)
	for _, c := range [][3]string{
		{"GET", "/orgs/org3/audit/streams", ""},
		{"POST", "/orgs/org3/audit/streams", `{"url":"http://rx.invalid/"}`},
		{"GET", "/orgs/org3/audit/streams/1", ""},
		{"PATCH", "/orgs/org3/audit/streams/1", `{"active":false}`},
		{"DELETE", "/orgs/org3/audit/streams/1", ""},
		{"POST", "/orgs/org3/audit/streams/1/rotate_secret", ""},
	} {
		for name, tok := range map[string]string{"no organization scope": readUser, "public-only": publicOnly} {
			resp := call(t, r, tok, c[0], c[1], c[2])
			assert.Equal(t, http.StatusForbidden, resp.Code, "%s %s %s: %s", name, c[0], c[1], resp.Body.String())
		}
	}

	noAdmin := newToken(t, 1, auth_model.AccessTokenScopeWriteOrganization)
	for _, c := range [][3]string{
		{"GET", "/admin/audit/streams", ""},
		{"POST", "/admin/audit/streams", `{"url":"http://rx.invalid/"}`},
		{"GET", "/admin/audit/streams/1", ""},
		{"PATCH", "/admin/audit/streams/1", `{"active":false}`},
		{"DELETE", "/admin/audit/streams/1", ""},
		{"POST", "/admin/audit/streams/1/rotate_secret", ""},
	} {
		resp := call(t, r, noAdmin, c[0], c[1], c[2])
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s %s: %s", c[0], c[1], resp.Body.String())
	}
}
