// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package storage // slithub: BR-ADMIN-06-008

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMinioSaveServerSideEncryption(t *testing.T) {
	var mu sync.Mutex
	var starts []string // the SSE header of each request that starts an upload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, initiate := r.URL.Query()["uploads"]
		put := r.Method == http.MethodPut && r.URL.Query().Get("partNumber") == "" && strings.Contains(r.URL.Path, "/f")
		if initiate || put {
			mu.Lock()
			starts = append(starts, r.Header.Get("X-Amz-Server-Side-Encryption"))
			mu.Unlock()
		}
		w.Header().Set("ETag", `"0123456789abcdef0123456789abcdef"`)
		switch {
		case initiate:
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><Bucket>bkt</Bucket><Key>f</Key><UploadId>u</UploadId></InitiateMultipartUploadResult>`)
		case r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><Bucket>bkt</Bucket><Key>f</Key><ETag>"e-1"</ETag></CompleteMultipartUploadResult>`)
		}
	}))
	defer srv.Close()

	for _, c := range []struct {
		sse  bool
		size int64
		want string
	}{{true, 3, "AES256"}, {true, -1, "AES256"}, {false, 3, ""}, {false, -1, ""}} {
		s, err := NewMinioStorage(t.Context(), &setting.Storage{Type: setting.MinioStorageType, MinioConfig: setting.MinioStorageConfig{
			Endpoint: strings.TrimPrefix(srv.URL, "http://"), Bucket: "bkt", Location: "us-east-1", AccessKeyID: "k", SecretAccessKey: "s", SlithubSSE: c.sse,
		}})
		require.NoError(t, err)
		starts = nil
		_, err = s.Save("f", strings.NewReader("abc"), c.size)
		require.NoError(t, err)
		assert.Equal(t, []string{c.want}, starts, "sse %v size %d", c.sse, c.size)
	}
}
