// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/routers/common"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionReadOffWithCORSCredentials(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.SessionConfig.Provider, "memory"))
	t.Cleanup(test.MockVariableValue(&setting.SessionConfig.ProviderConfig, ""))
	t.Cleanup(test.MockVariableValue(&sessioner, common.MustInitSessioner()))
	// If this test initialized the once guard, restore it to its unused state.
	sessionerOnce.Do(func() {
		t.Cleanup(func() { sessionerOnce = sync.Once{} })
	})

	seedCookie := func(uid any, rowID int64) *http.Cookie {
		t.Helper()
		seed := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
		sessioner(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			store := session.GetContextSession(req)
			require.NotNil(t, store)
			require.NoError(t, store.Set(session.KeyUID, uid))
			if rowID != 0 {
				require.NoError(t, store.Set(session.KeySlithubSessionID, rowID))
			}
		})).ServeHTTP(seed, req)
		response := seed.Result()
		defer response.Body.Close()
		for _, cookie := range response.Cookies() {
			if cookie.Name == setting.SessionConfig.CookieName {
				require.True(t, cookie.Value != "", "the in-memory middleware issued a nonempty session cookie")
				t.Cleanup(func() {
					req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
					req.AddCookie(cookie)
					sessioner(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
						store := session.GetContextSession(req)
						if assert.True(t, store != nil, "the synthetic session store is available for cleanup") {
							assert.True(t, store.Destroy(w, req) == nil, "the synthetic session was removed")
						}
					})).ServeHTTP(httptest.NewRecorder(), req)
				})
				return cookie
			}
		}
		require.FailNow(t, "the in-memory middleware did not issue a session cookie")
		return nil
	}

	// A nonnumeric UID lets the test distinguish a session read from a skipped read without looking up a user.
	inertCookie := seedCookie("synthetic", 0)
	for _, c := range []struct {
		name                string
		enabled, credential bool
		wantRead            bool
	}{
		{"defaults", false, false, true},
		{"cors_only", true, false, true},
		{"credentials_only", false, true, true},
		{"cors_with_credentials", true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Cleanup(test.MockVariableValue(&setting.CORSConfig.Enabled, c.enabled))
			t.Cleanup(test.MockVariableValue(&setting.CORSConfig.AllowCredentials, c.credential))
			ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/user")
			ctx.Req.AddCookie(inertCookie)

			SessionRead(ctx)

			// AuthShared marks the request with zero after reading a session that has no valid UID.
			uid, read := ctx.Data["SignedUserID"]
			assert.Equal(t, c.wantRead, read)
			if c.wantRead {
				assert.Equal(t, int64(0), uid)
			}
			assert.False(t, ctx.IsSigned)
			assert.True(t, ctx.Doer == nil, "the request remains anonymous")
		})
	}

	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.True(t, user.IsActive)
	now := timeutil.TimeStampNow()
	row := &slithub_signin_model.Session{UserID: user.ID, SignedInUnix: now, LastSeenUnix: now}
	require.NoError(t, slithub_signin_model.InsertSession(t.Context(), row))
	t.Cleanup(func() {
		assert.NoError(t, slithub_signin_model.DeleteSessions(context.WithoutCancel(t.Context()), row))
	})
	userCookie := seedCookie(user.ID, row.ID)

	t.Run("ordinary_read_signs_in_user", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.CORSConfig.Enabled, false))
		t.Cleanup(test.MockVariableValue(&setting.CORSConfig.AllowCredentials, false))
		ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/user")
		ctx.Req.AddCookie(userCookie)

		SessionRead(ctx)

		require.True(t, ctx.IsSigned)
		require.True(t, ctx.Doer != nil, "session lookup returned the fixture user")
		assert.Equal(t, user.ID, ctx.Doer.ID)
		assert.Equal(t, user.ID, ctx.Data["SignedUserID"])
	})
	t.Run("cors_with_credentials_denies_same_session", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.CORSConfig.Enabled, true))
		t.Cleanup(test.MockVariableValue(&setting.CORSConfig.AllowCredentials, true))
		ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/user")
		ctx.Req.AddCookie(userCookie)

		SessionRead(ctx)

		assert.False(t, ctx.IsSigned)
		assert.True(t, ctx.Doer == nil, "the request remains anonymous")
		_, read := ctx.Data["SignedUserID"]
		assert.False(t, read, "session verification was skipped")
	})
}
