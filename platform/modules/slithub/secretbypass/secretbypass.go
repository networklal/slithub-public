// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package secretbypass carries the reason a permitted user gives to push a known secret past push protection
// (BR-CR-07-020): validation, request data, and the push option of the server's own push.
package secretbypass

import (
	"context"
	"strings"
	"unicode/utf8"

	"gitea.dev/modules/web/middleware"
)

const (
	// PushOptionKey is the git push option (git push -o secret-bypass-reason=<text>).
	PushOptionKey = "secret-bypass-reason"
	// FormField is the web form field and the JSON field of the API.
	FormField = "secret_bypass_reason"
	// DataKey is the request data key holding the reason of a web or API request.
	DataKey = "SlithubSecretBypassReason"
	// ReasonMax is the format width of the audit reason, not operator-tunable (A-50), as auditmeta.AttributionMax.
	ReasonMax = 255
)

// Valid reports whether reason, trimmed, is 1 to ReasonMax runes without control characters.
func Valid(reason string) bool {
	reason = strings.TrimSpace(reason)
	n := utf8.RuneCountInString(reason)
	if n < 1 || n > ReasonMax {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Set stores a valid reason, trimmed, in the request data. "" stores nothing and is true; an invalid value
// stores nothing and is false. Without request data nothing is stored.
func Set(ctx context.Context, raw string) bool {
	if raw == "" {
		return true
	}
	if !Valid(raw) {
		return false
	}
	if data := middleware.GetContextData(ctx); data != nil {
		data[DataKey] = strings.TrimSpace(raw)
	}
	return true
}

// PushOptions is the push option of the request's reason, or nil when the request data holds none.
func PushOptions(ctx context.Context) []string {
	data := middleware.GetContextData(ctx)
	if data == nil {
		return nil
	}
	if reason, ok := data[DataKey].(string); ok && reason != "" {
		return []string{PushOptionKey + "=" + reason}
	}
	return nil
}
