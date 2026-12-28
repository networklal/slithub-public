// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package netaddr

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/chi-middleware/proxy"
	"github.com/stretchr/testify/assert"
)

func TestPrefix(t *testing.T) {
	assert.Equal(t, "198.51.100.7", Prefix("198.51.100.7:443", 64))
	assert.Equal(t, "198.51.100.7", Prefix("198.51.100.7", 64))
	assert.Equal(t, "2001:db8:1:2::/64", Prefix("[2001:db8:1:2::5]:443", 64))
	assert.Equal(t, "2001:db8:1:2::5", Prefix("[2001:db8:1:2::5]:443", 128))
	assert.Equal(t, "192.0.2.1", Prefix("[::ffff:192.0.2.1]:80", 64))
	assert.Equal(t, "@", Prefix("@", 64))
	assert.Equal(t, "not-an-ip", Prefix("not-an-ip:22", 64))
}

func TestParsePrefixes(t *testing.T) {
	ps := ParsePrefixes([]string{"10.1.2.3/8", " 192.0.2.4 ", "bogus", "2001:db8::/32", "::ffff:198.51.100.1"})
	if assert.Len(t, ps, 4) {
		assert.Equal(t, "10.0.0.0/8", ps[0].String())
		assert.Equal(t, "192.0.2.4/32", ps[1].String())
		assert.Equal(t, "2001:db8::/32", ps[2].String())
		assert.Equal(t, "198.51.100.1/32", ps[3].String())
	}
	assert.True(t, Contains(ps, "10.9.9.9:1"))
	assert.True(t, Contains(ps, "[::ffff:192.0.2.4]:1"))
	assert.True(t, Contains(ps, "[2001:db8:5::1]:1"))
	assert.False(t, Contains(ps, "192.0.2.5"))
	assert.False(t, Contains(ps, "not-an-ip"))
}

func TestWithoutRealIP(t *testing.T) {
	opt := proxy.NewForwardedHeadersOptions().WithForwardLimit(1).ClearTrustedProxies().ClearTrustedNetworks().AddTrustedNetwork("127.0.0.0/8")
	var got string
	h := WithoutRealIP(proxy.ForwardedHeaders(opt))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = Host(r.RemoteAddr)
	}))
	serve := func(peer string, hdr map[string]string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = peer
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		return got
	}
	assert.Equal(t, "198.51.100.1", serve("127.0.0.1:5000", map[string]string{"X-Real-IP": "203.0.113.9", "X-Forwarded-For": "198.51.100.1"}))
	assert.Equal(t, "127.0.0.1", serve("127.0.0.1:5000", map[string]string{"X-Real-IP": "203.0.113.9"}))
	assert.Equal(t, "192.0.2.5", serve("192.0.2.5:5000", map[string]string{"X-Forwarded-For": "198.51.100.1"}))
}
