// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
)

// randomSuffixLength is the length of the random suffix after the numbered tries (D8; robustness constant, A-50).
const randomSuffixLength = 6

// normalize turns each run of characters outside [A-Za-z0-9] into one dash and trims dashes (016 Rules 1-3).
func normalize(userName string) string {
	var b strings.Builder
	dash := false
	for _, r := range userName {
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			continue
		}
		dash = true
	}
	return b.String()
}

// fit cuts base so that base+suffix is at most maxLen characters.
func fit(base, suffix string, maxLen int) string {
	if n := maxLen - len(suffix); len(base) > n {
		base = strings.TrimRight(base[:max(n, 0)], "-")
	}
	return base + suffix
}

// free reports whether name can be given to a new account.
func free(ctx context.Context, name string) (bool, error) {
	if user_model.IsUsableUsername(name) != nil {
		return false, nil
	}
	exist, err := user_model.IsUserExist(ctx, 0, name)
	return !exist, err
}

// Username derives a free username from the IdP userName (D8, 016 #1).
func Username(ctx context.Context, userName string) (string, error) {
	base := normalize(userName)
	maxLen := int(registry.Int(registry.KeySCIMUsernameMaxLength, instance))
	if base == "" {
		return "", newErr(http.StatusBadRequest, scimTypeValue, "userName: rule max_length: no usable characters remain after normalisation")
	}
	if len(base) > maxLen {
		return "", newErr(http.StatusBadRequest, scimTypeValue, "userName: rule max_length: the username is longer than %d characters (%s)", maxLen, registry.KeySCIMUsernameMaxLength)
	}
	candidates := []string{base}
	for i := int64(1); i <= registry.Int(registry.KeySCIMSuffixTries, instance); i++ {
		candidates = append(candidates, fit(base, "-"+strconv.FormatInt(i, 10), maxLen))
	}
	candidates = append(candidates, fit(base, "-"+strings.ToLower(util.CryptoRandomString(randomSuffixLength)), maxLen))
	for _, name := range candidates {
		ok, err := free(ctx, name)
		if err != nil {
			return "", err
		}
		if ok {
			return name, nil
		}
	}
	return "", newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: no free username derived from %q", userName)
}
