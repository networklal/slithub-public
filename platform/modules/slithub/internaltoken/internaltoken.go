// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package internaltoken signs and verifies the short-lived tokens that
// authenticate every call to the internal API (BR-SEARCH-05-019).
package internaltoken

import (
	"errors"
	"time"

	"gitea.dev/modules/setting"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// MaxLifetime is the longest accepted token lifetime. BR-SEARCH-05-019 Rule 1 reference value (reading RS-27):
	// a compiled constant, because CLI processes that sign tokens cannot read the registry.
	MaxLifetime = 300 * time.Second
	// Leeway is the clock skew accepted on iat and exp. BR-SEARCH-05-019 Rule 1 reference value (reading RS-27).
	Leeway = 30 * time.Second
)

var (
	errNoSecret = errors.New("internal token secret is not configured")
	errInvalid  = errors.New("invalid internal token")
)

// Sign returns an HS256 token valid for MaxLifetime from now.
func Sign(now time.Time) (string, error) {
	if setting.InternalToken == "" {
		return "", errNoSecret
	}
	claims := jwt.RegisteredClaims{
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(MaxLifetime)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(setting.InternalToken))
}

// Verify checks signature, algorithm, expiry and lifetime. Every failure returns the same error, which holds no token text.
func Verify(token string, now time.Time) error {
	if setting.InternalToken == "" || token == "" {
		return errInvalid
	}
	claims := &jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return []byte(setting.InternalToken), nil
	},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(Leeway),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return errInvalid
	}
	if !claims.ExpiresAt.After(claims.IssuedAt.Time) || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > MaxLifetime {
		return errInvalid
	}
	return nil
}
