// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refused bundle is told on the page and changes nothing.
func TestTLSTrustRefused(t *testing.T) {
	prepareAudited(t, registry.KeyEgressCABundle, "")
	ctx, resp := contexttest.MockContext(t, "POST /-/admin/tls/trust")
	contexttest.LoadUser(t, ctx, 1)
	ctx.Req.PostForm = url.Values{"bundle": {"junk"}}
	TLSTrustPost(ctx)
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Contains(t, ctx.Data["TLSErrorTrust"], "ca_bundle")
	assert.Empty(t, ctx.Data["TLSBundle"])
}

// A form that cannot be read is not an emptied field: the stored CAs stay.
func TestTLSTrustUnreadForm(t *testing.T) {
	prepareAudited(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	scope := registry.Scope{Kind: registry.ScopeInstance}
	_, err := slithub_setting.Set(t.Context(), admin, scope, registry.KeyEgressCABundle, string(test.NewTestCert(t, "root", test.CertOptions{CA: true}).PEM))
	require.NoError(t, err)
	stored := registry.String(registry.KeyEgressCABundle, scope)
	require.NotEmpty(t, stored)
	events := func() int64 {
		n, err := db.GetEngine(t.Context()).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	before := events()

	for name, body := range map[string]string{
		"no field":   "other=1",
		"too large":  "bundle=&pad=" + strings.Repeat("a", 10<<20),
		"bad escape": "bundle=&pad=%zz",
	} {
		ctx, resp := contexttest.MockContext(t, "POST /-/admin/tls/trust")
		contexttest.LoadUser(t, ctx, 1)
		ctx.Req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx.Req.Body = io.NopCloser(strings.NewReader(body))
		ctx.Req.Form, ctx.Req.PostForm = nil, nil
		TLSTrustPost(ctx)
		assert.Equal(t, http.StatusOK, resp.Code, name)
		assert.Contains(t, ctx.Data["TLSErrorTrust"], "could not be read", name)
		assert.Equal(t, stored, registry.String(registry.KeyEgressCABundle, scope), name)
		assert.Equal(t, before, events(), name)
	}
}
