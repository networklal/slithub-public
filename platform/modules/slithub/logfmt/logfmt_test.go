// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package logfmt

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/log"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatterJSON(t *testing.T) {
	ev := &log.Event{Time: time.Date(2026, 11, 12, 10, 0, 0, 5, time.UTC), Level: log.INFO, Filename: "a.go", Line: 3, MsgSimpleText: "login password=hunter2"}
	var o map[string]any
	require.NoError(t, json.Unmarshal(Formatter(true)(&log.WriterMode{}, ev, FieldsFormat, Fields{"stream": "api", "status": 200}), &o))
	assert.Equal(t, "api", o["stream"])
	assert.Equal(t, "info", o["level"])
	assert.Equal(t, "2026-11-12T10:00:00.000000005Z", o["time"])
	assert.EqualValues(t, 200, o["status"])

	o = nil
	require.NoError(t, json.Unmarshal(Formatter(true)(&log.WriterMode{Prefix: "exceptions"}, ev, "login %s", "x"), &o))
	assert.Equal(t, "exceptions", o["stream"])
	assert.Equal(t, "a.go:3", o["caller"])
	assert.Equal(t, "login password=[redacted]", o["msg"])
}

func TestFormatterText(t *testing.T) {
	ev := &log.Event{Time: time.Now(), Level: log.INFO, MsgSimpleText: "GET /x?token=abc"}
	out := string(Formatter(false)(&log.WriterMode{}, ev, "GET %s", "/x?token=abc"))
	assert.Contains(t, out, "GET /x?token=[redacted]")
	assert.True(t, strings.HasSuffix(out, "\n"))
	// a structured line stays JSON on a text writer (a conn receiver without SLITHUB_JSON)
	assert.True(t, strings.HasPrefix(string(Formatter(false)(&log.WriterMode{}, ev, FieldsFormat, Fields{"stream": "api"})), "{"))
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"password=hunter2 next":                          "password=[redacted] next",
		"token: abc123":                                  "token: [redacted]",
		"Authorization: Bearer abc.def":                  "Authorization: [redacted] [redacted]",
		"clone https://bob:pw@example.com/x.git":         "clone https://[redacted]@example.com/x.git",
		"sha 0123456789abcdef0123456789abcdef01234567 x": "sha [redacted] x",
		// secret-scan:fixture
		"-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----": "[redacted]",
		"GET /api/v1/version?access_token=xyz&a=1":                    "GET /api/v1/version?access_token=[redacted]&a=1",
		"key gta_abcDEF123":                    "key [redacted]",
		"plain text stays":                     "plain text stays",
		"cache redis://:pw@host:6379/0":        "cache redis://[redacted]@host:6379/0",
		"clone https://user:secret@host/r.git": "clone https://[redacted]@host/r.git",
		"{\"token\":\"x1\"}":                   "{\"token\":[redacted]}",
		"clone https://u:pa@ss@host/r":         "clone https://[redacted]@host/r",
	} {
		assert.Equal(t, want, Redact(in), in)
	}
}

func TestLevelFor(t *testing.T) {
	defer ApplyLevel("config")
	SetConfiguredLevel(log.INFO)
	assert.Equal(t, log.INFO, LevelFor(log.INFO))
	ApplyLevel("debug")
	assert.Equal(t, log.DEBUG, LevelFor(log.INFO))
	assert.Equal(t, log.ERROR, LevelFor(log.ERROR), "a writer with its own level keeps it")
	ApplyLevel("config")
	assert.Equal(t, log.INFO, LevelFor(log.INFO))
	ApplyLevel("error")
	SetConfiguredLevel(log.WARN)
	assert.Equal(t, log.INFO, LevelFor(log.INFO), "an Info writer under a Warn global keeps Info")
	assert.Equal(t, log.ERROR, LevelFor(log.WARN))
}

func TestRouterLogRedactsInvitationToken(t *testing.T) {
	gen := func(n int) string {
		b := make([]byte, n)
		_, err := rand.Read(b)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)[:n]
	}
	repoTok, orgTok := gen(43), gen(25)
	const routerFormat = "router: %s %v %s for %s, %v %v in %v @ %s"
	line := func(asJSON bool, uri string) string {
		args := []any{"completed", "GET", uri, "127.0.0.1:1", 200, "OK", "1.0ms", "web.go:1"}
		ev := &log.Event{Time: time.Now(), Level: log.INFO, MsgSimpleText: fmt.Sprintf(routerFormat, args...)}
		return string(Formatter(asJSON)(&log.WriterMode{}, ev, routerFormat, args...))
	}
	for _, asJSON := range []bool{false, true} {
		out := line(asJSON, "/repo/invite/"+repoTok)
		assert.NotContains(t, out, repoTok)
		assert.Contains(t, out, "/repo/invite/[redacted]")
		out = line(asJSON, "/org/invite/"+orgTok+"?x=1")
		assert.NotContains(t, out, orgTok)
		assert.Contains(t, out, "/org/invite/[redacted]?x=1")
		assert.Contains(t, line(asJSON, "/repo/create"), "/repo/create")
	}
}

// BR-IAM-02-001: the sign-in page holds the accept link encoded in redirect_to.
func TestRouterLogRedactsEncodedInvitationToken(t *testing.T) {
	const token, format = "w19encodedToken0123456789", "router: GET %s"
	for _, asJSON := range []bool{false, true} {
		for _, slash := range []string{"%2F", "%2f"} {
			for _, kind := range []string{"repo", "org"} {
				prefix := slash + kind + slash + "invite" + slash
				args := []any{"/user/login?redirect_to=" + prefix + token}
				ev := &log.Event{Time: time.Now(), Level: log.INFO, MsgSimpleText: fmt.Sprintf(format, args...)}
				out := string(Formatter(asJSON)(&log.WriterMode{}, ev, format, args...))
				assert.NotContains(t, out, token)
				assert.Contains(t, out, prefix+"[redacted]")
			}
		}
	}
}
