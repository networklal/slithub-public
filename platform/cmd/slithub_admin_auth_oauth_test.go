// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/services/auth/source/oauth2"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

// TestAddOAuthPKCEAndExternalIDClaim: add-oauth and update-oauth set --pkce and --external-id-claim, and a source
// without a client secret is refused with the rule secret unless PKCE is on (contract S45 D5, D7, D10).
func TestAddOAuthPKCEAndExternalIDClaim(t *testing.T) {
	add := func(args ...string) (*auth_model.Source, error) {
		var created *auth_model.Source
		a := &authService{
			initDB:           func(context.Context) error { return nil },
			createAuthSource: func(_ context.Context, s *auth_model.Source) error { created = s; return nil },
		}
		app := &cli.Command{Flags: microcmdAuthAddOauth().Flags, Action: a.runAddOauth}
		err := app.Run(t.Context(), append([]string{"oauth-test"}, args...))
		return created, err
	}
	base := []string{"--name", "dex", "--provider", "openidConnect", "--key", "k", "--auto-discover-url", "https://idp.test/dex"}

	src, err := add(append(base, "--pkce", "--external-id-claim", "email")...)
	require.NoError(t, err)
	cfg := src.Cfg.(*oauth2.Source)
	assert.True(t, cfg.SlithubPKCE)
	assert.Equal(t, "email", cfg.ExternalIDClaim)
	assert.Empty(t, cfg.ClientSecret)

	_, err = add(base...)
	assert.ErrorContains(t, err, "rule secret")

	update := func(stored *oauth2.Source, args ...string) (*oauth2.Source, error) {
		var saved *auth_model.Source
		a := &authService{
			initDB: func(context.Context) error { return nil },
			getAuthSourceByID: func(context.Context, int64) (*auth_model.Source, error) {
				return &auth_model.Source{ID: 1, Type: auth_model.OAuth2, Name: "dex", IsActive: true, Cfg: stored}, nil
			},
			updateAuthSource: func(_ context.Context, s *auth_model.Source) error { saved = s; return nil },
		}
		app := &cli.Command{Flags: microcmdAuthUpdateOauth().Flags, Action: a.runUpdateOauth}
		err := app.Run(t.Context(), append([]string{"oauth-test", "--id", "1"}, args...))
		if saved == nil {
			return nil, err
		}
		return saved.Cfg.(*oauth2.Source), err
	}
	got, err := update(&oauth2.Source{Provider: "openidConnect", ClientSecret: "s"}, "--pkce", "--external-id-claim", "email")
	require.NoError(t, err)
	assert.True(t, got.SlithubPKCE)
	assert.Equal(t, "email", got.ExternalIDClaim)

	got, err = update(&oauth2.Source{Provider: "openidConnect", ClientSecret: "s", SlithubPKCE: true, ExternalIDClaim: "email"},
		"--pkce=false", "--external-id-claim", "")
	require.NoError(t, err)
	assert.False(t, got.SlithubPKCE)
	assert.Empty(t, got.ExternalIDClaim)

	got, err = update(&oauth2.Source{Provider: "openidConnect", SlithubPKCE: true}, "--pkce=false")
	assert.ErrorContains(t, err, "rule secret")
	assert.Nil(t, got)
}
