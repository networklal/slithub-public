// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditmeta

import (
	"context"
	"errors"
	"strings"

	"gitea.dev/modules/log"
)

type safeFailuresKey struct{}

// WithSafeFailures marks the context of one SCIM change (contract X17g 4.6): a lost audit event of this call is
// logged without names and without the database error.
func WithSafeFailures(ctx context.Context) context.Context {
	return context.WithValue(ctx, safeFailuresKey{}, true)
}

// LogSafeFailure writes the line of a lost audit event for a marked context and returns true. Without the mark it
// does nothing, so the writer logs its present line.
func LogSafeFailure(ctx context.Context, action, scopeType string, scopeID int64, err error) bool {
	if safe, _ := ctx.Value(safeFailuresKey{}).(bool); !safe {
		return false
	}
	log.Error("Error writing audit event action=%s scope=%s/%d to database: %s", action, scopeType, scopeID, FailureClass(err))
	return true
}

// sqlStater is an error of the PostgreSQL driver; the interface keeps the driver out of this package.
type sqlStater interface {
	error
	SQLState() string
}

// sqlStateLength is the fixed length of a PostgreSQL error code.
const sqlStateLength = 5

// FailureClass names the kind of err for the log: "sqlstate_<code>" for a database error with a well-formed code,
// else "other". It never returns a part of the message, because PostgreSQL can quote a value in it.
func FailureClass(err error) string {
	if e, ok := errors.AsType[sqlStater](err); ok {
		code := e.SQLState()
		if len(code) == sqlStateLength && strings.Trim(code, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
			return "sqlstate_" + code
		}
	}
	return "other"
}
