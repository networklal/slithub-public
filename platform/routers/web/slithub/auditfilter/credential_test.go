// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditfilter

import (
	"html/template"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCredentialNamesOwnTokensOnly (contract X16c 4.4): the viewer's own token is named, also in the labelled form of
// S39; a token of another user is not; other credential kinds stay out of the map.
func TestCredentialNamesOwnTokensOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, _ := contexttest.MockContext(t, "/user/settings/audit_logs")
	contexttest.LoadUser(t, ctx, 2) // token 3 "Token A" is user 2's; token 1 is user 1's
	CredentialNames(ctx, []*audit_model.Event{
		{ActorCredential: "access-token:3"},
		{ActorCredential: "access-token:3 (slpat_)"},
		{ActorCredential: "access-token:1"},
		{ActorCredential: "access-token:1 (slpat_)"},
		{ActorCredential: "oauth2-grant:5"},
		{ActorCredential: ""},
	})
	names := ctx.Data["SlithubAuditCredentialNames"].(map[string]template.HTML)
	assert.Equal(t, map[string]template.HTML{
		"access-token:3":          "slithub.audit.via_token_named:Token A",
		"access-token:3 (slpat_)": "slithub.audit.via_token_named:Token A (slpat_)",
		"access-token:1":          "slithub.audit.via_token",
		"access-token:1 (slpat_)": "slithub.audit.via_token (slpat_)",
	}, names)
}

func TestCredentialNamesEscapeMarkup(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, _ := contexttest.MockContext(t, "/user/settings/audit_logs")
	contexttest.LoadUser(t, ctx, 2)
	updated, err := db.GetEngine(ctx).ID(3).Where("uid = ?", ctx.Doer.ID).Cols("name").
		Update(&auth_model.AccessToken{Name: "<b>x</b>"})
	require.NoError(t, err)
	require.EqualValues(t, 1, updated)

	const plain = "access-token:3"
	const labelled = "access-token:3 (<i>y</i>)"
	CredentialNames(ctx, []*audit_model.Event{
		{ActorCredential: plain},
		{ActorCredential: labelled},
	})
	names := ctx.Data["SlithubAuditCredentialNames"].(map[string]template.HTML)
	for _, key := range []string{plain, labelled} {
		name := string(names[key])
		assert.Contains(t, name, "&lt;b&gt;x&lt;/b&gt;")
		assert.NotContains(t, name, "<b>")
		assert.NotContains(t, name, "<i>")
	}
	assert.Contains(t, string(names[labelled]), "&lt;i&gt;y&lt;/i&gt;")
}
