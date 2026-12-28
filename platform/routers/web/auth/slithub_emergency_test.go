// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-023

import (
	gocontext "context"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	slithub_recovery "gitea.dev/services/slithub/recovery"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const emergencyFixtureCode = "x17pEmergencyFixtureCode" // secret-scan:fixture test-only value

// emergencyFixture makes uid the setup account with one fixture code while the ordinary password form is off
// (contract X17p); it returns a counter of the unused codes of uid, called with the running (sub)test so a failure
// stops that test. SQL tracing stays off for these credential-bearing cases.
func emergencyFixture(t *testing.T, uid int64) func(*testing.T) int64 {
	t.Helper()
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false)
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableCaptcha, false))
	t.Cleanup(test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, false))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	require.NoError(t, slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: "acme", UserID: uid}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(gocontext.Background()).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	})
	require.True(t, slithub_recovery_model.ReplaceCodes(ctx, uid, []string{emergencyFixtureCode}) == nil, "store the fixture code")
	t.Cleanup(func() {
		_, _ = db.GetEngine(gocontext.Background()).Where("user_id = ?", uid).Delete(new(slithub_recovery_model.Code))
	})
	return func(t *testing.T) int64 {
		t.Helper()
		n, err := slithub_recovery_model.CountUnused(t.Context(), uid)
		require.NoError(t, err)
		return n
	}
}

// emergencyRequest builds a request to the emergency page from addr; form travels url-encoded in the body only.
func emergencyRequest(t *testing.T, target, addr string, form url.Values) (*context.Context, *httptest.ResponseRecorder) {
	t.Helper()
	ctx, resp := contexttest.MockContext(t, target, contexttest.MockContextOption{SessionStore: session.NewMockMemStore("x17p-" + addr)})
	ctx.Req.RemoteAddr = addr // the limiters are process-wide: every case keeps its own address
	ctx.Req.Host = "slithub.test"
	if form != nil {
		ctx.Req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx.Req.Body = io.NopCloser(strings.NewReader(form.Encode()))
		ctx.Req.Form = nil // the handler parses the body as for a real request
	}
	return ctx, resp
}

func emergencyPost(t *testing.T, addr, name, code string) (*context.Context, *httptest.ResponseRecorder) {
	t.Helper()
	ctx, resp := emergencyRequest(t, "POST /user/login/recovery", addr, url.Values{"user_name": {name}, "password": {code}})
	EmergencySignIn(ctx)
	return ctx, resp
}

func emergencyRefusals(t *testing.T) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(slithub_recovery.ActionCodeRefuse)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// emergencyEchoes reports whether a page data string or a response header carries value.
func emergencyEchoes(ctx *context.Context, resp *httptest.ResponseRecorder, value string) bool {
	for _, v := range ctx.Data {
		switch s := v.(type) {
		case string:
			if strings.Contains(s, value) {
				return true
			}
		case template.HTML:
			if strings.Contains(string(s), value) {
				return true
			}
		}
	}
	for _, vs := range resp.Header() {
		for _, v := range vs {
			if strings.Contains(v, value) {
				return true
			}
		}
	}
	return false
}

// TestEmergencySignInOnlyWhilePasswordFormOff: GET and POST answer 404 while the ordinary form is on and consume
// nothing; with the form off the page is served with no-store and the ordinary password POST stays refused.
func TestEmergencySignInOnlyWhilePasswordFormOff(t *testing.T) {
	unused := emergencyFixture(t, 1)
	before := unused(t)

	t.Run("form on: 404", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, true)()
		ctx, resp := emergencyRequest(t, "GET /user/login/recovery", "10.71.8.1:4000", nil)
		EmergencySignIn(ctx)
		assert.Equal(t, http.StatusNotFound, resp.Code)
		_, resp = emergencyPost(t, "10.71.8.1:4000", "user1", emergencyFixtureCode)
		assert.Equal(t, http.StatusNotFound, resp.Code)
		assert.Equal(t, before, unused(t), "no code is consumed while the page is off")
	})

	t.Run("form off: served with no-store", func(t *testing.T) {
		ctx, resp := emergencyRequest(t, "GET /user/login/recovery", "10.71.8.2:4000", nil)
		EmergencySignIn(ctx)
		assert.Equal(t, http.StatusOK, resp.Code)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		assert.Nil(t, ctx.Data["EmergencyError"])
	})

	t.Run("ordinary password POST stays disabled", func(t *testing.T) {
		ctx, resp := contexttest.MockContext(t, "POST /user/login", contexttest.MockContextOption{SessionStore: session.NewMockMemStore("x17p-ordinary")})
		ctx.Req.RemoteAddr = "10.71.8.3:4000"
		web.SetForm(ctx, &forms.SignInForm{UserName: "user1", Password: emergencyFixtureCode})
		SignInPost(ctx)
		assert.Equal(t, http.StatusForbidden, resp.Code)
		assert.Nil(t, ctx.Session.Get(session.KeyUID))
		assert.Equal(t, before, unused(t), "the ordinary form consumes no code")
	})
}

// TestEmergencySignInRefusesBeforeProcessing: a cross-origin POST is refused with 403 and credentials in the query
// string with 400, before any check; the same code then still signs in from the same origin.
func TestEmergencySignInRefusesBeforeProcessing(t *testing.T) {
	unused := emergencyFixture(t, 1)
	before, refusals := unused(t), emergencyRefusals(t)
	body := url.Values{"user_name": {"user1"}, "password": {emergencyFixtureCode}}

	for _, h := range [][2]string{{"Sec-Fetch-Site", "cross-site"}, {"Origin", "https://elsewhere.test"}} {
		ctx, resp := emergencyRequest(t, "POST /user/login/recovery", "10.71.8.10:4000", body)
		ctx.Req.Header.Set(h[0], h[1])
		EmergencySignIn(ctx)
		assert.Equal(t, http.StatusForbidden, resp.Code, h[0])
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"), h[0])
		assert.Nil(t, ctx.Session.Get(session.KeyUID), h[0])
	}

	ctx, resp := emergencyRequest(t, "POST /user/login/recovery?"+body.Encode(), "10.71.8.11:4000", nil)
	EmergencySignIn(ctx)
	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	assert.Nil(t, ctx.Session.Get(session.KeyUID))

	assert.Equal(t, before, unused(t), "a refused request consumes no code")
	assert.Equal(t, refusals, emergencyRefusals(t), "a request refused before processing records no code refusal")

	ctx, resp = emergencyRequest(t, "POST /user/login/recovery", "10.71.8.12:4000", body)
	ctx.Req.Header.Set("Sec-Fetch-Site", "same-origin")
	EmergencySignIn(ctx)
	assert.Equal(t, http.StatusSeeOther, resp.Code, "the untouched code still signs in from the same origin")
}

// TestEmergencySignInGenericRefusal: ordinary users, a wrong code and an ineligible setup account all get the same
// generic error, no session and no echoed value; nothing is consumed.
func TestEmergencySignInGenericRefusal(t *testing.T) {
	check := func(t *testing.T, addr, name, value string) {
		t.Helper()
		ctx, resp := emergencyPost(t, addr, name, value)
		assert.Equal(t, http.StatusOK, resp.Code)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		shown, _ := ctx.Data["EmergencyError"].(bool)
		assert.True(t, shown, "the generic error is shown")
		assert.Nil(t, ctx.Session.Get(session.KeyUID))
		assert.False(t, emergencyEchoes(ctx, resp, value), "the answer carries no submitted value")
		assert.False(t, emergencyEchoes(ctx, resp, name), "the answer carries no submitted name")
	}

	t.Run("ordinary users and a wrong code", func(t *testing.T) {
		unused := emergencyFixture(t, 1)
		before, refusals := unused(t), emergencyRefusals(t)
		check(t, "10.71.8.20:4000", "user2", emergencyFixtureCode)
		check(t, "10.71.8.21:4000", "user2", "password") // secret-scan:fixture the public fixture password of user2
		assert.Equal(t, before, unused(t), "a code typed for another name is not consumed")
		check(t, "10.71.8.22:4000", "user1", "x17pWrongFixtureCode") // secret-scan:fixture test-only value
		assert.Equal(t, before, unused(t), "a wrong code consumes nothing")
		assert.Equal(t, refusals+1, emergencyRefusals(t), "the wrong code is audited as a refusal")
	})

	t.Run("setup account that is no site administrator", func(t *testing.T) {
		unused := emergencyFixture(t, 2)
		before, refusals := unused(t), emergencyRefusals(t)
		check(t, "10.71.8.23:4000", "user2", emergencyFixtureCode)
		assert.Equal(t, before, unused(t), "an ineligible setup account consumes nothing")
		assert.Equal(t, refusals+1, emergencyRefusals(t), "the ineligible attempt is audited as a refusal")
	})
}

// TestEmergencySignInKeepsLimits: the shared S46 per-address window applies to the emergency page. With the window
// below the sign-in bucket burst, the refusals that fill it get the generic error, and then even the valid code is
// refused unconsumed with 429 and Retry-After.
func TestEmergencySignInKeepsLimits(t *testing.T) {
	unused := emergencyFixture(t, 1)
	const perHour = 2 // below the sign-in bucket burst (10), so only the S46 window can answer 429 here
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthRecoveryAttemptsPerHour, Value: int64(perHour)}})
	t.Cleanup(func() { registry.Replace(nil) })
	before, refusals := unused(t), emergencyRefusals(t)
	const addr = "10.71.8.30:4000"
	for range perHour {
		_, resp := emergencyPost(t, addr, "user1", "x17pWrongFixtureCode") // secret-scan:fixture test-only value
		require.Equal(t, http.StatusOK, resp.Code, "a refusal inside the window gets the generic error")
	}
	ctx, resp := emergencyPost(t, addr, "user1", emergencyFixtureCode)
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.NotEmpty(t, resp.Header().Get("Retry-After"))
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	assert.Nil(t, ctx.Session.Get(session.KeyUID))
	assert.Equal(t, before, unused(t), "a limited request consumes no code")
	// the sign-in bucket answers 429 without an audit event; the S46 window records a limited refusal
	assert.Equal(t, refusals+perHour+1, emergencyRefusals(t), "the 429 comes from the S46 window")
}

// TestEmergencySignInSuccessAndReplay: the code signs the setup account in through a regenerated session with no
// remember cookie or token, and the same code is refused the second time.
func TestEmergencySignInSuccessAndReplay(t *testing.T) {
	unused := emergencyFixture(t, 1)
	before := unused(t)
	rotated := 0
	defer test.MockVariableValue(&session.BeforeRegenerateSession,
		append(slices.Clone(session.BeforeRegenerateSession), func(http.ResponseWriter, *http.Request) { rotated++ }))()

	ctx, resp := emergencyPost(t, "10.71.8.40:4000", "user1", emergencyFixtureCode)
	require.Equal(t, http.StatusSeeOther, resp.Code)
	assert.EqualValues(t, 1, ctx.Session.Get(session.KeyUID))
	assert.Positive(t, rotated, "the session is regenerated at sign-in")
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	for _, c := range resp.Result().Cookies() {
		assert.NotEqual(t, setting.CookieRememberName, c.Name, "no remember cookie")
	}
	assert.Zero(t, unittest.GetCount(t, &auth_model.AuthToken{UserID: 1}), "no remember token")
	assert.False(t, emergencyEchoes(ctx, resp, emergencyFixtureCode), "the answer carries no submitted value")
	assert.Equal(t, before-1, unused(t), "exactly one code is consumed")

	ctx, resp = emergencyPost(t, "10.71.8.41:4000", "user1", emergencyFixtureCode)
	assert.Equal(t, http.StatusOK, resp.Code)
	shown, _ := ctx.Data["EmergencyError"].(bool)
	assert.True(t, shown, "a used code gets the generic error")
	assert.Nil(t, ctx.Session.Get(session.KeyUID), "a used code signs nobody in")
}

// TestEmergencySignInSecondFactorFirst: an enrolled second factor is asked for, and the session holds no signed-in
// user before it.
func TestEmergencySignInSecondFactorFirst(t *testing.T) {
	emergencyFixture(t, 1)
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(gocontext.Background()).Where("uid = ?", 1).Delete(new(auth_model.TwoFactor))
	})

	ctx, resp := emergencyPost(t, "10.71.8.50:4000", "user1", emergencyFixtureCode)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, setting.AppSubURL+"/user/two_factor", test.RedirectURL(resp))
	assert.Nil(t, ctx.Session.Get(session.KeyUID), "no signed-in session before the second factor")
	assert.EqualValues(t, 1, ctx.Session.Get("twofaUid"))
	remember, ok := ctx.Session.Get("twofaRemember").(bool)
	assert.True(t, ok && !remember, "remember stays off through the second factor")
}
