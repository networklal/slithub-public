// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"errors"
	"testing"
	"time"

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()

	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("dest=webhook host=h.example outcome=switch_off", "u:p", "8080", "q=1").StopMark("dest=webhook host=h.example outcome=switch_off")
	registry.Replace(nil)
	err := DestWebhook.Check(ctx, "http://u:p@h.example:8080/x?q=1")
	assert.ErrorIs(t, err, ErrEgressOff)
	assert.ErrorIs(t, err, policy.ErrDenied)
	assert.ErrorContains(t, err, "outbound destination is switched off: webhook (egress.webhook_enabled)")
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true, false, false, false}, filtered)

	lc.Filter("dest=webhook host=h.example outcome=switch_on").StopMark("dest=webhook host=h.example outcome=switch_on")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: DestWebhook.Key(), Value: true}})
	require.NoError(t, DestWebhook.Check(ctx, "h.example:443"))
	filtered, _ = lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)

	assert.True(t, DestWebhook.On())
	assert.False(t, DestGit.On())
	assert.False(t, Destination("nope").On())
	assert.ErrorIs(t, Destination("nope").Check(ctx, "h.example"), ErrEgressOff)
	assert.False(t, errors.Is(DestWebhook.Check(ctx, ""), ErrEgressOff))
}

func TestEntries(t *testing.T) {
	assert.Len(t, All, 14) // siem added by S9 (BR-GOV-02-021), logforward by S12 (BR-ADMIN-07-004), backup by W19 (BR-ADMIN-06-008)
	n := 0
	for _, e := range registry.Entries() {
		if e.Kind == registry.KindSwitch && len(e.Key) > 7 && e.Key[:7] == "egress." {
			n++
		}
	}
	assert.Equal(t, len(All), n, "registry egress switches and egress.All differ")
	for _, d := range All {
		e, ok := registry.Lookup(d.Key())
		require.True(t, ok, d)
		assert.Equal(t, registry.KindSwitch, e.Kind)
		assert.Equal(t, registry.TypeBool, e.Type)
		assert.Equal(t, false, e.Default())
		assert.Equal(t, []registry.ScopeKind{registry.ScopeInstance}, e.Scopes)
		assert.False(t, e.Lockable)
	}
}

func TestBareHost(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "-",
		"h.example":              "h.example",
		"h.example:25":           "h.example",
		"[::1]:389":              "::1",
		"ldaps://u:p@h:636/x?y":  "h",
		"https://h.example/path": "h.example",
		"github":                 "github",
	} {
		assert.Equal(t, want, bareHost(in), in)
	}
}

func TestBareHostCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"u:pw@h:389":     "h",
		"user@h":         "h",
		"h/p?x=1":        "h",
		"u:p@[::1]:389":  "::1",
		"u:pw@h:389/x?y": "h",
	} {
		got := bareHost(in)
		assert.Equal(t, want, got, in)
		assert.NotContains(t, got, "pw", in)
	}
}
