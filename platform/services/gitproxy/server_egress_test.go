// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

// TestGitSwitchOff: with the switch off, the git proxy refuses every path and logs one line [F4 contract 4.3].
func TestGitSwitchOff(t *testing.T) {
	registry.Replace(nil)
	echo := startEcho(t)
	srv := newServer(policy.NewPolicy("test", policy.Lax, policy.WithAllow("loopback", ""), policy.WithSwitch(slithub_egress.DestGit)), testAuth, nil)
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	for _, tc := range []struct{ method, target, direct string }{
		{http.MethodConnect, echo, ""},
		{http.MethodConnect, echo, "1"},
		{http.MethodGet, "http://" + echo + "/info/refs", ""},
	} {
		lc.Filter("dest=git host=127.0.0.1 outcome=switch_off").StopMark("dest=git host=127.0.0.1 outcome=switch_off")
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.Header.Set("Proxy-Authorization", testAuth)
		if tc.direct != "" {
			req.Header.Set(directHeader, tc.direct)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, tc)
		assert.Contains(t, rec.Body.String(), "egress: target denied by policy", tc)
		filtered, _ := lc.Check(100 * time.Millisecond)
		assert.Equal(t, []bool{true}, filtered, tc)
	}
}
