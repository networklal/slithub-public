// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"
	slithub_invite "gitea.dev/services/slithub/invite"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestShareRefused: BR-ORG-02-027 Rule 4, SEC-X16b1: the link to the share settings goes to an administrator of the
// project only, the message is escaped, and another error sends no text.
func TestShareRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	refusal := &slithub_invite.Error{Status: http.StatusUnprocessableEntity, Msg: "share: rule share_visibility: <b>g</b>", Project: repo}

	for doer, linked := range map[int64]bool{2: true, 4: false} {
		ctx, resp := contexttest.MockContext(t, "POST /user2/repo1/settings")
		contexttest.LoadUser(t, ctx, doer)
		ShareRefused(ctx, refusal, "slithub.share.refused_private")
		assert.Equal(t, http.StatusBadRequest, resp.Code)
		body := test.ParseJSONError(resp.Body.Bytes()).ErrorMessage
		assert.Contains(t, body, "share: rule share_visibility: &lt;b&gt;g&lt;/b&gt;")
		assert.Contains(t, body, "data-slithub-refusal")
		assert.Equal(t, linked, strings.Contains(body, `href="/user2/repo1/settings/groups"`), "doer %d", doer)
	}

	ctx, resp := contexttest.MockContext(t, "POST /user2/repo1/settings")
	contexttest.LoadUser(t, ctx, 2)
	ShareRefused(ctx, errors.New("s3cr3t detail"), "slithub.share.refused_private")
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.NotContains(t, resp.Body.String(), "s3cr3t detail")
}

// TestShareRefusedFlash: BR-ORG-02-027 Rule 4, SEC-X16b1 (contract X17, A-276): what the sanitizer leaves of the flash on
// the next page: the mark that gives it focus and style, the escaped message, and the link for an administrator only.
func TestShareRefusedFlash(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	refusal := &slithub_invite.Error{Status: http.StatusUnprocessableEntity, Msg: "share: rule share_visibility: <b>g</b>", Project: repo}

	for doer, linked := range map[int64]bool{2: true, 4: false} {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings")
		contexttest.LoadUser(t, ctx, doer)
		require.True(t, ShareRefusedFlash(ctx, refusal, "slithub.share.refused_visibility", "/user/settings"))
		assert.Equal(t, http.StatusSeeOther, resp.Code)
		assert.Equal(t, "/user/settings", resp.Header().Get("Location"))

		page := string(templates.NewRenderUtils(ctx).RenderFlashMessage("error", ctx.Flash.ErrorMsg))
		assert.Contains(t, page, `<span id="slithub-share-refusal"><strong>`)
		assert.Contains(t, page, "share: rule share_visibility: &lt;b&gt;g&lt;/b&gt;")
		assert.Equal(t, linked, strings.Contains(page, `<a href="/user2/repo1/settings/groups" rel="nofollow">`), "doer %d", doer)
		assert.Equal(t, linked, strings.Contains(page, "<a "), "doer %d", doer)
	}

	ctx, _ := contexttest.MockContext(t, "POST /user/settings")
	contexttest.LoadUser(t, ctx, 2)
	assert.False(t, ShareRefusedFlash(ctx, errors.New("other"), "slithub.share.refused_visibility", "/user/settings"))
	assert.Empty(t, ctx.Flash.ErrorMsg)
}
