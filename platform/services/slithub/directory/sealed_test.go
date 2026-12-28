// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"testing"

	"gitea.dev/models/auth"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/slithub/directory"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuth2SecretEvent: a stored source (with its sealed member) against the one that the edit page builds.
func TestOAuth2SecretEvent(t *testing.T) {
	prepare(t)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestOAuth2.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	cfg := func(secret string) *oauth2.Source {
		return &oauth2.Source{Provider: "github", ClientID: "k", ClientSecret: secret}
	}
	src := &auth.Source{Type: auth.OAuth2, Name: "x28-oauth", IsActive: true, Cfg: cfg("made-up-one")}
	require.NoError(t, auth_service.CreateSource(ctx, src))
	save := func(secret string) {
		s, err := auth.GetSourceByID(ctx, src.ID)
		require.NoError(t, err)
		require.NotEmpty(t, s.Cfg.(*oauth2.Source).ClientSecretEncrypt)
		s.Cfg = cfg(secret)
		require.NoError(t, auth_service.UpdateSource(ctx, s))
	}
	save("made-up-one")
	assert.Len(t, events(t, directory.ActionAuthSourceUpdate), 1, "no change gives no event")
	save("made-up-two")
	es := events(t, directory.ActionAuthSourceUpdate)
	require.Len(t, es, 2)
	before, after := meta(es[1])["before"].(map[string]any), meta(es[1])["after"].(map[string]any)
	assert.Equal(t, "changed", after["client_secret"])
	delete(before, "client_secret")
	delete(after, "client_secret")
	assert.Equal(t, before, after, "nothing but the secret differs")
	assert.NotContains(t, es[1].Metadata, "made-up")
}
