// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting // slithub: BR-IAM-04-001

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX24ForeignOAuthAppEditNotFound: contract X24 item 10, web: another user's application answers like a missing one.
func TestX24ForeignOAuthAppEditNotFound(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	app := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1})
	edit := func(uid, id int64) int {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/applications/oauth2/"+strconv.FormatInt(id, 10))
		contexttest.LoadUser(t, ctx, uid)
		ctx.SetPathParam("id", strconv.FormatInt(id, 10))
		web.SetForm(ctx, &forms.EditOAuth2ApplicationForm{Name: "x24", RedirectURIs: "https://x24.example.org/cb"})
		OAuthApplicationsEdit(ctx)
		return resp.Code
	}
	assert.Equal(t, http.StatusNotFound, edit(5, app.ID))
	assert.Equal(t, http.StatusNotFound, edit(5, 999999))
	assert.Equal(t, app.Name, unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1}).Name)
	assert.Equal(t, http.StatusSeeOther, edit(app.UID, app.ID))
	del := func(uid, id int64) int {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/applications/oauth2/"+strconv.FormatInt(id, 10)+"/delete")
		contexttest.LoadUser(t, ctx, uid)
		ctx.SetPathParam("id", strconv.FormatInt(id, 10))
		DeleteOAuth2Application(ctx)
		return resp.Code
	}
	assert.Equal(t, http.StatusNotFound, del(5, app.ID))
	assert.Equal(t, http.StatusNotFound, del(5, 999999))
	unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1})
}
