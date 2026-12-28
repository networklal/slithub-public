// Copyright 2025 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backend

import (
	"net/http"          // slithub: BR-SEARCH-05-019
	"net/http/httptest" // slithub: BR-SEARCH-05-019
	"strings"           // slithub: BR-SEARCH-05-019
	"testing"
	"time" // slithub: BR-SEARCH-05-019

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/internaltoken" // slithub: BR-SEARCH-05-019
	"gitea.dev/modules/test"

	"github.com/charmbracelet/git-lfs-transfer/transfer" // slithub: BR-SEARCH-05-019
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require" // slithub: BR-SEARCH-05-019
)

func TestToInternalLFSURL(t *testing.T) {
	defer test.MockVariableValue(&setting.LocalURL, "http://localurl/")()
	defer test.MockVariableValue(&setting.AppSubURL, "/sub")()
	cases := []struct {
		url      string
		expected string
	}{
		{"http://appurl/any", ""},
		{"http://appurl/sub/any", ""},
		{"http://appurl/sub/owner/repo/any", ""},
		{"http://appurl/sub/owner/repo/info/any", ""},
		{"http://appurl/sub/owner/repo/info/lfs/any", "http://localurl/api/internal/repo/owner/repo/info/lfs/any"},
	}
	for _, c := range cases {
		assert.Equal(t, c.expected, toInternalLFSURL(c.url), c.url)
	}
}

func TestIsInternalLFSURL(t *testing.T) {
	defer test.MockVariableValue(&setting.LocalURL, "http://localurl/")()
	defer test.MockVariableValue(&setting.InternalToken, "mock-token")()
	cases := []struct {
		url      string
		expected bool
	}{
		{"", false},
		{"http://otherurl/api/internal/repo/owner/repo/info/lfs/any", false},
		{"http://localurl/api/internal/repo/owner/repo/info/lfs/any", true},
		{"http://localurl/api/internal/repo/owner/repo/info", false},
		{"http://localurl/api/internal/misc/owner/repo/info/lfs/any", false},
		{"http://localurl/api/internal/owner/repo/info/lfs/any", false},
		{"http://localurl/api/internal/foo/bar", false},
	}
	for _, c := range cases {
		req := newInternalRequestLFS(t.Context(), c.url, "GET", nil, nil)
		assert.Equal(t, c.expected, req != nil, c.url)
		assert.Equal(t, c.expected, isInternalLFSURL(c.url), c.url)
	}
}

// slithub: BR-SEARCH-05-019
type nopLogger struct{} // slithub: BR-SEARCH-05-019
// slithub: BR-SEARCH-05-019
func (nopLogger) Log(string, ...any) {} // slithub: BR-SEARCH-05-019
// slithub: BR-SEARCH-05-019
// TestLFSTransferSigned: a production operation (Batch) sends the signed token of NewInternalRequest, not the raw secret. // slithub: BR-SEARCH-05-019
func TestLFSTransferSigned(t *testing.T) { // slithub: BR-SEARCH-05-019
	const secret = "mock-token"                                                               // slithub: BR-SEARCH-05-019
	defer test.MockVariableValue(&setting.InternalToken, secret)()                            // slithub: BR-SEARCH-05-019
	var got string                                                                            // slithub: BR-SEARCH-05-019
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // slithub: BR-SEARCH-05-019
		got = r.Header.Get(headerGiteaInternalAuth) // slithub: BR-SEARCH-05-019
		_, _ = w.Write([]byte(`{"objects":[]}`))    // slithub: BR-SEARCH-05-019
	})) // slithub: BR-SEARCH-05-019
	defer srv.Close()                                              // slithub: BR-SEARCH-05-019
	defer test.MockVariableValue(&setting.LocalURL, srv.URL+"/")() // slithub: BR-SEARCH-05-019
	// slithub: BR-SEARCH-05-019
	b, err := New(t.Context(), "api/internal/repo/owner/repo.git/info/lfs", "download", "x", nopLogger{})                         // slithub: BR-SEARCH-05-019
	require.NoError(t, err)                                                                                                       // slithub: BR-SEARCH-05-019
	_, _ = b.Batch("", []transfer.BatchItem{{Pointer: transfer.Pointer{Oid: strings.Repeat("a", 64), Size: 1}}}, transfer.Args{}) // slithub: BR-SEARCH-05-019
	// slithub: BR-SEARCH-05-019
	tok, ok := strings.CutPrefix(got, "Bearer ")                                // slithub: BR-SEARCH-05-019
	require.True(t, ok, "outgoing header is not a bearer token")                // slithub: BR-SEARCH-05-019
	assert.False(t, got == secret || tok == secret, "raw internal secret sent") // slithub: BR-SEARCH-05-019
	assert.NoError(t, internaltoken.Verify(tok, time.Now()))                    // slithub: BR-SEARCH-05-019
} // slithub: BR-SEARCH-05-019
