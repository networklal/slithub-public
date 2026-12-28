// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	gojson "encoding/json" //nolint:depguard // jsonschema decodes numbers as encoding/json.Number
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/util"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExportV1(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	n := exportPageSize + 1
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		for range n {
			if err := RecordTx(ctx, admin, audit_model.RepositoryCreate, repoScope, nil, "changed"); err != nil {
				return err
			}
		}
		return nil
	}))

	schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(SchemaV1))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("urn:slithub:audit-event:v1", schema))
	sch, err := c.Compile("urn:slithub:audit-event:v1")
	require.NoError(t, err)

	var buf bytes.Buffer
	var total int64
	opts := &audit_model.EventSearchOptions{Sort: audit_model.SortTimestampAsc}
	require.NoError(t, ExportV1(t.Context(), admin, opts, &buf, func(n int64) { total = n }))
	assert.EqualValues(t, n, total)
	parsed, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	raw, ok := parsed.([]any)
	require.True(t, ok)
	require.Len(t, raw, n) // crosses the page boundary at exportPageSize

	var all []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Find(&all))
	byID := map[int64]*audit_model.Event{}
	ids := make([]int64, len(all))
	for i, e := range all {
		byID[e.ID], ids[i] = e, e.ID
	}
	chain, err := slithub_audit_model.ChainRows(t.Context(), ids)
	require.NoError(t, err)
	for _, el := range []any{raw[0], raw[n-1]} {
		id, err := el.(map[string]any)["id"].(gojson.Number).Int64()
		require.NoError(t, err)
		b, err := json.Marshal(ToV1(byID[id], chain[id]))
		require.NoError(t, err)
		want, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		require.NoError(t, err)
		assert.Equal(t, want, el)
		assert.NoError(t, sch.Validate(el))
	}

	started := false
	err = ExportV1(t.Context(), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), opts, &buf, func(int64) { started = true })
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, started)
}
