// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-04-001

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	base "gitea.dev/modules/migration"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The version text of a source must not decide what an import reads.
func TestSlithubGiteaDownloaderVersionText(t *testing.T) {
	// three items with a page size of two: the second page holds the third
	page := func(w http.ResponseWriter, r *http.Request, item string) {
		items := []string{fmt.Sprintf(item, 1), fmt.Sprintf(item, 2), fmt.Sprintf(item, 3)}
		n, _ := strconv.Atoi(r.URL.Query().Get("page"))
		from := min((max(n, 1)-1)*2, len(items))
		_, _ = w.Write([]byte("[" + strings.Join(items[from:min(from+2, len(items))], ",") + "]"))
	}
	for _, version := range []string{"1.28.3-slithub", "1.26.0-rc0", "28.3.0+slithub"} {
		t.Run(version, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/version":
					_, _ = fmt.Fprintf(w, `{"version":%q}`, version)
				case "/api/v1/settings/api":
					_, _ = w.Write([]byte(`{"max_response_items":2}`))
				case "/api/v1/repos/o/r/labels":
					page(w, r, `{"name":"label%d"}`)
				case "/api/v1/repos/o/r/issues":
					_, _ = w.Write([]byte(`[{"number":1,"user":{"id":1}}]`))
				case "/api/v1/repos/o/r/issues/1/reactions":
					page(w, r, `{"user":{"id":%d},"content":"+1"}`)
				case "/api/v1/repos/o/r/issues/comments/1/reactions":
					_, _ = w.Write([]byte(`[{"user":{"id":1},"content":"+1"}]`))
				case "/api/v1/repos/o/r/issues/1/comments":
					_, _ = w.Write([]byte(`[{"id":1,"user":{"id":1}}]`))
				case "/api/v1/repos/o/r/pulls/1/reviews":
					page(w, r, `{"id":%d,"user":{"id":1},"state":"APPROVED"}`)
				default:
					_, _ = w.Write([]byte(`[]`))
				}
			}))
			defer server.Close()

			d, err := NewGiteaDownloader(t.Context(), server.URL, "o/r", "", "", "")
			require.NoError(t, err)

			labels, err := d.GetLabels(t.Context())
			require.NoError(t, err)
			assert.Len(t, labels, 3, "labels past the first page")

			issues, _, err := d.GetIssues(t.Context(), 1, 2)
			require.NoError(t, err)
			require.Len(t, issues, 1)
			assert.Len(t, issues[0].Reactions, 3, "issue reactions")

			comments, _, err := d.GetComments(t.Context(), &base.Issue{Number: 1, ForeignIndex: 1})
			require.NoError(t, err)
			require.Len(t, comments, 1)
			assert.Len(t, comments[0].Reactions, 1, "comment reactions")

			reviews, err := d.GetReviews(t.Context(), &base.PullRequest{Number: 1, ForeignIndex: 1})
			require.NoError(t, err)
			assert.Len(t, reviews, 3, "reviews")
		})
	}
}
