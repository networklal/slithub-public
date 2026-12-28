// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql

import (
	"context"
	"errors"
	"testing"

	gqlgo "github.com/graph-gophers/graphql-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemaParses(t *testing.T) {
	_, err := buildSchema(10, 250)
	require.NoError(t, err)
}

func TestDepthLimit(t *testing.T) {
	s, err := buildSchema(2, 250)
	require.NoError(t, err)
	assert.Empty(t, s.Validate(`{ repository(owner:"a", name:"b") { name } }`))
	deep := `mutation { createIssue(input: {repositoryId: "1", title: "x"}) { ...P } }
fragment P on CreateIssuePayload { issue { ...I } }
fragment I on Issue { id }`
	assert.NotEmpty(t, s.Validate(deep))
}

// tooMany reports whether executing query is refused by the selection limit. The caller's empty token scope makes
// the resolver refuse with FORBIDDEN before any database access when the limit lets the document through.
func tooMany(s *gqlgo.Schema, query string) bool {
	ctx := context.WithValue(context.Background(), callerKey{}, &caller{hasScope: true})
	for _, e := range s.Exec(ctx, query, "", nil).Errors {
		if errors.Is(e, gqlgo.ErrTooManySelections) {
			return true
		}
	}
	return false
}

func TestCostLimit(t *testing.T) {
	s, err := buildSchema(10, 2)
	require.NoError(t, err)
	assert.False(t, tooMany(s, `{ repository(owner:"a", name:"b") { name } }`))
	assert.True(t, tooMany(s, `{ repository(owner:"a", name:"b") { name id } }`))
}

func TestErrorExtensions(t *testing.T) {
	e := &gqlError{codeForbidden, "token does not have required scope: write:issue"}
	assert.Equal(t, map[string]any{"code": "FORBIDDEN"}, e.Extensions())
	assert.Equal(t, "token does not have required scope: write:issue", e.Error())
}
