// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauth2

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/gorilla/sessions"
	"github.com/markbates/goth/gothic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuth2Switch: with the switch off, provider registration is refused; with it on, the callout redirects [F4 contract 4.3].
func TestOAuth2Switch(t *testing.T) {
	source := &Source{
		Provider: "gitea", // custom URLs default to gitea.com; nothing is fetched at creation
		ConfigBase: auth.ConfigBase{
			AuthSource: &auth.Source{ID: 13, Type: auth.OAuth2, Name: "egress-switch", IsActive: true},
		},
	}
	t.Cleanup(func() { registry.Replace(nil); RemoveProviderFromGothic(source.AuthSource.Name) })

	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("dest=oauth2 host=gitea outcome=switch_off").StopMark("dest=oauth2 host=gitea outcome=switch_off")
	registry.Replace(nil)
	assert.ErrorIs(t, RegisterProviderWithGothic(source.AuthSource.Name, source), slithub_egress.ErrEgressOff)
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)

	defer test.MockVariableValue(&gothic.Store, sessions.Store(sessions.NewCookieStore([]byte(strings.Repeat("k", 32)))))()
	defer test.MockVariableValue(&gothic.GetProviderName, func(req *http.Request) (string, error) { return req.Header.Get(ProviderHeaderKey), nil })()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestOAuth2.Key(), Value: true}})
	rec := httptest.NewRecorder()
	require.NoError(t, source.Callout(httptest.NewRequest(http.MethodGet, "/user/oauth2/egress-switch", nil), rec))
	assert.Equal(t, http.StatusTemporaryRedirect, rec.Code)
}
