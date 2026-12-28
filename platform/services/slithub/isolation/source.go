// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package isolation

import (
	"net/http"
	"strings"

	"gitea.dev/modules/setting"
)

// absolute puts a path of the application (without the sub-path of AppURL) on the main origin; never the request host.
func absolute(path string) string {
	return strings.TrimSuffix(setting.AppURL, "/") + path
}

// isAttachmentPath picks the attachment families of the content paths (D4).
func isAttachmentPath(s []string) bool {
	n := len(s)
	return (n == 2 && s[0] == "attachments") || (n == 4 && s[2] == "attachments") ||
		(n == 5 && s[2] == "releases" && s[3] == "attachments") ||
		(n == 6 && (s[2] == "issues" || s[2] == "pulls") && s[4] == "attachments") ||
		(n == 6 && s[2] == "releases" && s[3] == "download")
}

// SourcePage is the main-origin page that shows the content of a refused file path and makes a fresh signed link
// (D12). It is never user content and is built from the request path alone. False when there is none, and always for
// an attachment path, which gets the fixed 404 (A-241).
func SourcePage(req *http.Request) (string, bool) {
	s := strings.Split(strings.Trim(routePath(req), "/"), "/")
	if isAttachmentPath(s) {
		return "", false
	}
	// the request path may hold more segments than the routed one (nested groups): count from the end
	orig := strings.Split(strings.Trim(req.URL.EscapedPath(), "/"), "/")
	at := len(orig) - len(s) + 2
	if len(s) < 3 || at < 1 || at >= len(orig) {
		return "", false
	}
	repoPath := "/" + strings.Join(orig[:at], "/")
	switch {
	case s[2] == "wiki":
		return absolute(repoPath + "/wiki"), true
	case len(s) > 3 && (s[3] == "branch" || s[3] == "tag" || s[3] == "commit"):
		return absolute(repoPath + "/src/" + strings.Join(orig[at+1:], "/")), true
	}
	return absolute(repoPath), true
}
