// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"regexp"
)

// no .* after contents: "." does not match a decoded newline in a file path
var largePath = regexp.MustCompile(`^/api/v1/repos/[^/]+/[^/]+/(contents(/|$)|diffpatch$)`)

// largeRequest reports whether r is a files API or diffpatch write over threshold bytes or of unknown length
// (BR-REPO-02-052 Rule 2).
func largeRequest(r *http.Request, threshold int64) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodDelete:
		return (r.ContentLength > threshold || r.ContentLength == -1) && largePath.MatchString(r.URL.Path)
	}
	return false
}
