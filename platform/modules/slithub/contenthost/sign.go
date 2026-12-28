// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package contenthost

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/setting"
)

// The query parameters of a signed link.
const (
	ParamUser      = "sl_u"
	ParamExpires   = "sl_e"
	ParamSignature = "sl_s"
)

// signedLinkLifetime bounds what a copied link is worth (ruling P6, A-50): anyone holding it opens that one file
// until it expires.
const signedLinkLifetime = 30 * time.Minute

var (
	ErrExpired      = errors.New("signed link expired")
	ErrBadSignature = errors.New("signed link signature does not match")
)

// canonicalPath escapes every segment the same way: a template or a browser may escape a character such as "(" that
// the link did not, and both spellings name the same file. An escaped slash stays inside its segment.
func canonicalPath(escaped string) string {
	segs := strings.Split(escaped, "/")
	for i, s := range segs {
		if d, err := url.PathUnescape(s); err == nil {
			segs[i] = url.PathEscape(d)
		}
	}
	return strings.Join(segs, "/")
}

func signature(path, uid, expires string) []byte {
	derive := hmac.New(sha256.New, []byte(setting.SecretKey))
	derive.Write([]byte("slithub content link v1"))
	mac := hmac.New(sha256.New, derive.Sum(nil))
	mac.Write([]byte(canonicalPath(path) + "\x00" + uid + "\x00" + expires))
	return mac.Sum(nil)
}

// Sign returns the query parameters that let uid open the escaped path until the lifetime ends (D10).
func Sign(path string, uid int64, now time.Time) url.Values {
	u, e := strconv.FormatInt(uid, 10), strconv.FormatInt(now.Add(signedLinkLifetime).Unix(), 10)
	return url.Values{
		ParamUser:      {u},
		ParamExpires:   {e},
		ParamSignature: {base64.RawURLEncoding.EncodeToString(signature(path, u, e))},
	}
}

// Verify returns the user of a signed link for the escaped path.
func Verify(path string, q url.Values, now time.Time) (int64, error) {
	u, e := q.Get(ParamUser), q.Get(ParamExpires)
	got, err := base64.RawURLEncoding.DecodeString(q.Get(ParamSignature))
	if err != nil || setting.SecretKey == "" || !hmac.Equal(got, signature(path, u, e)) {
		return 0, ErrBadSignature
	}
	uid, err := strconv.ParseInt(u, 10, 64)
	if err != nil || uid <= 0 {
		return 0, ErrBadSignature
	}
	expires, err := strconv.ParseInt(e, 10, 64)
	if err != nil {
		return 0, ErrBadSignature
	}
	if now.Unix() >= expires {
		return 0, ErrExpired
	}
	return uid, nil
}
