// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fixturePassword = "password" // secret-scan:fixture: the password of every user of models/fixtures/user.yml
	wrongPassword   = "wrong"    // secret-scan:fixture
)

func TestWebauthnDeletePostClearsTwoFactorFlag(t *testing.T) {
	prepareAudited(t)
	cred, err := auth_model.CreateCredential(t.Context(), 2, "x4-key", &webauthn.Credential{ID: []byte("x4-web-key")})
	require.NoError(t, err)
	sess := session.NewMockMemStore("webauthn")
	require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, true))

	post := func(form *WebauthnDeleteForm) (int, string) {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/security/webauthn/delete", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		web.SetForm(ctx, form)
		WebauthnDeletePost(ctx)
		return resp.Code, resp.Body.String()
	}
	code, body := post(&WebauthnDeleteForm{ID: cred.ID})
	assert.Equal(t, http.StatusOK, code)
	assert.Contains(t, body, "/user/settings/security/webauthn/delete?id=", "the modal is sent to the confirmation page")

	code, _ = post(&WebauthnDeleteForm{ID: cred.ID, Confirm: true, Password: wrongPassword})
	assert.Equal(t, http.StatusOK, code)
	unittest.AssertExistsAndLoadBean(t, &auth_model.WebAuthnCredential{ID: cred.ID})

	code, _ = post(&WebauthnDeleteForm{ID: cred.ID + 1000, Confirm: true, Password: fixturePassword})
	assert.Equal(t, http.StatusNotFound, code)

	code, _ = post(&WebauthnDeleteForm{ID: cred.ID, Confirm: true, Password: fixturePassword})
	assert.Equal(t, http.StatusSeeOther, code)
	unittest.AssertNotExistsBean(t, &auth_model.WebAuthnCredential{ID: cred.ID})
	assert.Equal(t, false, sess.Get(session.KeyUserHasTwoFactorAuth), "no second factor left")
}

// TestWebauthnDeletePostIDInQuery posts as the upstream link-action does: an empty body, the id in the query only.
func TestWebauthnDeletePostIDInQuery(t *testing.T) {
	prepareAudited(t, registry.KeyAuthTwofactorRequired, registry.TwofactorAll)
	post := func(id int64) (*context.Context, int, string) {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/security/webauthn/delete?id="+strconv.FormatInt(id, 10))
		contexttest.LoadUser(t, ctx, 2)
		web.SetForm(ctx, &WebauthnDeleteForm{})
		WebauthnDeletePost(ctx)
		return ctx, resp.Code, resp.Body.String()
	}

	k1, err := auth_model.CreateCredential(t.Context(), 2, "x4-q1", &webauthn.Credential{ID: []byte("x4-q1")})
	require.NoError(t, err)
	ctx, code, body := post(k1.ID)
	assert.Equal(t, http.StatusOK, code)
	assert.NotEmpty(t, ctx.Flash.ErrorMsg, "the last key is refused")
	assert.NotContains(t, body, "/webauthn/delete?id=")
	unittest.AssertExistsAndLoadBean(t, &auth_model.WebAuthnCredential{ID: k1.ID})

	k2, err := auth_model.CreateCredential(t.Context(), 2, "x4-q2", &webauthn.Credential{ID: []byte("x4-q2")})
	require.NoError(t, err)
	ctx, code, body = post(k2.ID)
	assert.Equal(t, http.StatusOK, code)
	assert.Empty(t, ctx.Flash.ErrorMsg)
	assert.Contains(t, body, "/user/settings/security/webauthn/delete?id="+strconv.FormatInt(k2.ID, 10), "a non-last key goes to the proof page")

	t.Run("another user's key id in the query answers 404 and the key stays", func(t *testing.T) {
		other, err := auth_model.CreateCredential(t.Context(), 4, "x8-other", &webauthn.Credential{ID: []byte("x8-other")})
		require.NoError(t, err)
		_, code, _ := post(other.ID)
		assert.Equal(t, http.StatusNotFound, code)
		unittest.AssertExistsAndLoadBean(t, &auth_model.WebAuthnCredential{ID: other.ID})
	})
}
