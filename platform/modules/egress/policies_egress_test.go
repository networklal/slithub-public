// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F4 contract 4.3: every policy refuses with its switch off and logs one line per outbound path.

func switchOn(t *testing.T, ds ...slithub_egress.Destination) {
	t.Helper()
	var vs []registry.Value
	for _, d := range ds {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: d.Key(), Value: true})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func TestPolicySwitchOff(t *testing.T) {
	registry.Replace(nil)
	gitPolicy, err := NewGitPolicy()
	require.NoError(t, err)
	for d, p := range map[slithub_egress.Destination]*policy.Policy{
		slithub_egress.DestMigration: NewMigrationPolicy(slithub_egress.DestMigration),
		slithub_egress.DestLFS:       NewMigrationPolicy(slithub_egress.DestLFS),
		slithub_egress.DestGit:       gitPolicy,
		slithub_egress.DestWebhook:   NewWebhookPolicy(),
		slithub_egress.DestOpenID:    NewSecurityPolicy("openid", slithub_egress.DestOpenID),
		slithub_egress.DestAvatar:    NewSecurityPolicy("oauth2-avatar", slithub_egress.DestAvatar),
	} {
		lc, cleanup := test.NewLogChecker(log.DEFAULT)
		lc.Filter("dest=" + string(d) + " host=h.example outcome=switch_off").StopMark("dest=" + string(d) + " host=h.example outcome=switch_off")
		tr := p.NewHTTPTransport()
		assert.False(t, tr.ForceAttemptHTTP2, d)
		req, err := http.NewRequest(http.MethodGet, "http://h.example/", nil)
		require.NoError(t, err)
		_, err = tr.Proxy(req)
		assert.ErrorIs(t, err, slithub_egress.ErrEgressOff, d)
		filtered, _ := lc.Check(100 * time.Millisecond)
		assert.Equal(t, []bool{true}, filtered, d)
		cleanup()
	}
}

func TestWebhookSwitchPerRequest(t *testing.T) {
	defer test.MockVariableValue(&setting.Webhook.AllowedHostList, "loopback")()
	defer test.MockVariableValue(&setting.Webhook.ProxyURLFixed, nil)()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	get := func(c *http.Client) error {
		resp, err := c.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}
		return err
	}

	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	var onLines atomic.Int32
	lc.Filter("dest=webhook host=127.0.0.1 outcome=switch_on").StopMark("dest=webhook host=127.0.0.1 outcome=switch_on")
	switchOn(t, slithub_egress.DestWebhook)
	client := &http.Client{Transport: NewWebhookPolicy().NewHTTPTransport()}
	for range 2 {
		require.NoError(t, get(client))
		filtered, _ := lc.Check(100 * time.Millisecond)
		if len(filtered) == 1 && filtered[0] {
			onLines.Add(1)
		}
		lc.Filter("dest=webhook host=127.0.0.1 outcome=switch_on").StopMark("dest=webhook host=127.0.0.1 outcome=switch_on")
	}
	assert.EqualValues(t, 2, onLines.Load())
	assert.EqualValues(t, 1, conns.Load()) // the second request reused the kept-alive connection

	lc.Filter("dest=webhook host=127.0.0.1 outcome=switch_off").StopMark("dest=webhook host=127.0.0.1 outcome=switch_off")
	registry.Replace(nil)
	err := get(client) // same kept-alive connection, refused before it is picked
	assert.ErrorIs(t, err, slithub_egress.ErrEgressOff)
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)

	switchOn(t, slithub_egress.DestWebhook)
	setting.Webhook.AllowedHostList = ""
	lc.Filter("dest=webhook host=127.0.0.1 outcome=policy_denied").StopMark("dest=webhook host=127.0.0.1 outcome=policy_denied")
	client = &http.Client{Transport: NewWebhookPolicy().NewHTTPTransport()}
	err = get(client)
	assert.ErrorIs(t, err, policy.ErrDenied)
	assert.False(t, errors.Is(err, slithub_egress.ErrEgressOff))
	filtered, _ = lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)
}
