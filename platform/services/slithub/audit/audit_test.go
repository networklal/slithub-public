// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var repoScope = audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 4, Name: "user5/repo4"}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	// migration 2 creates head row 1 (F2 contract 4.1)
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func count(t *testing.T, bean any) int64 {
	n, err := db.GetEngine(t.Context()).Count(bean)
	require.NoError(t, err)
	return n
}

func failures(t *testing.T) float64 {
	return testutil.ToFloat64(slithub_audit_model.WriteFailures)
}

func record(t *testing.T, ctx context.Context, doer *user_model.User) {
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		return RecordTx(ctx, doer, audit_model.RepositoryCreate, repoScope, nil, "changed")
	}))
}

func TestRecordTxNeedsTransaction(t *testing.T) {
	prepare(t)
	assert.Error(t, RecordTx(t.Context(), nil, audit_model.RepositoryCreate, repoScope, nil, nil))
	assert.Zero(t, count(t, new(audit_model.Event)))
}

func TestRecordTxRollsBack(t *testing.T) {
	prepare(t)
	err := db.WithTx(t.Context(), func(ctx context.Context) error {
		if err := RecordTx(ctx, nil, audit_model.RepositoryCreate, repoScope, nil, nil); err != nil {
			return err
		}
		return errors.New("change failed")
	})
	assert.Error(t, err)
	assert.Zero(t, count(t, new(audit_model.Event)))
	assert.Zero(t, count(t, new(slithub_audit_model.ChainRow)))
}

func TestInjectedFailure(t *testing.T) {
	prepare(t)
	record(t, t.Context(), nil)
	// a chain row that takes the next seq makes every following chained insert fail on the primary key
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainRow{Seq: 2, EventID: 999999, StableID: "x", SchemaVersion: 1}))

	err := db.WithTx(t.Context(), func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Exec("UPDATE repository SET description='x' WHERE id=1"); err != nil {
			return err
		}
		return RecordTx(ctx, nil, audit_model.RepositoryCreate, repoScope, nil, nil)
	})
	assert.Error(t, err)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	assert.NotEqual(t, "x", repo.Description)

	before := failures(t)
	audit.Record(t.Context(), audit_model.RepositoryCreate, repoScope)
	assert.Equal(t, before+1, failures(t))
	assert.EqualValues(t, 1, count(t, new(audit_model.Event)))
}

func TestPrune(t *testing.T) {
	prepare(t)
	record(t, t.Context(), nil)
	record(t, t.Context(), nil)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = ? WHERE id > 0", time.Now().Add(-48*time.Hour).Unix())
	require.NoError(t, err)
	// the backdating breaks both hashes, but both events are pruned, so Verify starts after them at the anchor
	cron := &user_model.User{ID: -1, Name: "(Cron)"}

	require.NoError(t, Prune(t.Context(), cron, 0))
	assert.EqualValues(t, 2, count(t, new(audit_model.Event)))

	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.ErrorIs(t, Prune(t.Context(), user2, 24*time.Hour), util.ErrPermissionDenied)
	assert.EqualValues(t, 2, count(t, new(audit_model.Event)))

	require.NoError(t, Prune(t.Context(), cron, 24*time.Hour))
	assert.EqualValues(t, 1, count(t, new(slithub_audit_model.Anchor)))
	evs, _, err := audit_model.FindEvents(t.Context(), &audit_model.EventSearchOptions{})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	assert.Equal(t, ActionAuditEventsPrune, evs[0].Action)
	assert.EqualValues(t, -1, evs[0].ActorID)
	r, err := slithub_audit_model.Verify(t.Context())
	require.NoError(t, err)
	assert.True(t, r.OK)
}

// TestPruneRunsAfterGitPruneError (X15-27 (b)): a failing Git prune does not skip the general prune; Prune returns
// the Git error.
func TestPruneRunsAfterGitPruneError(t *testing.T) {
	prepare(t)
	recordOldGitEvents(t, 1)
	record(t, t.Context(), nil)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = ? WHERE action = ?", time.Now().Add(-48*time.Hour).Unix(), string(audit_model.RepositoryCreate))
	require.NoError(t, err)
	var git audit_model.Event
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(gitFetchAction())).Get(&git)
	require.NoError(t, err)
	require.True(t, has)
	// a drop row that already names the Git event makes the Git pass fail on the primary key
	require.NoError(t, slithub_audit_model.InsertDrops(t.Context(), []*slithub_audit_model.Drop{{EventID: git.ID, Seq: 1, Action: "git_fetch", DroppedUnix: 1}}))

	err = Prune(t.Context(), &user_model.User{ID: -1, Name: "(Cron)"}, 24*time.Hour)
	require.Error(t, err)
	assert.EqualValues(t, 1, count(t, new(slithub_audit_model.Anchor)), "the general prune ran")
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(audit_model.RepositoryCreate)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Zero(t, n, "events older than the period are pruned")
}

func TestRecordTxActors(t *testing.T) {
	prepare(t)
	doer := &user_model.User{ID: 4, Name: "user4"}
	ctx := audit.WithImpersonator(t.Context(), &user_model.User{ID: 1, Name: "user1"})
	record(t, ctx, doer)
	record(t, t.Context(), nil)
	evs, _, err := audit_model.FindEvents(t.Context(), &audit_model.EventSearchOptions{Sort: audit_model.SortTimestampAsc})
	require.NoError(t, err)
	require.Len(t, evs, 2)
	assert.EqualValues(t, 1, evs[0].ImpersonatorID)
	assert.EqualValues(t, 0, evs[1].ActorID)
	assert.Equal(t, "Unknown", evs[1].ActorName)
}

func TestListRepoEvents(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	record(t, t.Context(), owner)
	record(t, t.Context(), writer)

	evs, n, err := ListRepoEvents(t.Context(), owner, repo, nil, nil, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	assert.Len(t, evs, 2)

	evs, _, err = ListRepoEvents(t.Context(), writer, repo, nil, nil, db.ListOptions{})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	assert.Equal(t, "user4", evs[0].Actor.Name)

	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	_, _, err = ListRepoEvents(t.Context(), writer, private, nil, nil, db.ListOptions{})
	assert.ErrorIs(t, err, util.ErrNotExist)

	old := time.Now().Add(-200 * 24 * time.Hour)
	_, err = db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = ? WHERE actor_id = 4", timeutil.TimeStamp(old.Unix()))
	require.NoError(t, err)
	evs, _, err = ListRepoEvents(t.Context(), owner, repo, nil, nil, db.ListOptions{})
	require.NoError(t, err)
	assert.Len(t, evs, 1)
	since, until := old.Add(-time.Hour), old.Add(time.Hour)
	evs, _, err = ListRepoEvents(t.Context(), owner, repo, &since, &until, db.ListOptions{})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	assert.Equal(t, "user4", evs[0].Actor.Name)
	_, _, err = ListRepoEvents(t.Context(), owner, repo, &until, &since, db.ListOptions{})
	assert.ErrorIs(t, err, util.ErrInvalidArgument)

	schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(SchemaV1))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("urn:slithub:audit-event:v1", schema))
	sch, err := c.Compile("urn:slithub:audit-event:v1")
	require.NoError(t, err)
	all, _, err := audit_model.FindEvents(t.Context(), &audit_model.EventSearchOptions{})
	require.NoError(t, err)
	ids := make([]int64, len(all))
	for i, e := range all {
		ids[i] = e.ID
	}
	chain, err := slithub_audit_model.ChainRows(t.Context(), ids)
	require.NoError(t, err)
	for _, e := range all {
		require.NotNil(t, chain[e.ID])
		for _, row := range []*slithub_audit_model.ChainRow{chain[e.ID], nil} {
			b, err := json.Marshal(ToV1(e, row))
			require.NoError(t, err)
			v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
			require.NoError(t, err)
			assert.NoError(t, sch.Validate(v))
		}
	}

	_, _, err = ListRepoEvents(t.Context(), nil, repo, nil, nil, db.ListOptions{})
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestCheckRecordOutput(t *testing.T) {
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDisabled)()
	assert.Error(t, CheckRecordOutput())
	setting.Audit.RecordOutput = setting.AuditRecordOutputDatabase
	defer test.MockVariableValue(&setting.SecretKey, "")()
	assert.ErrorContains(t, CheckRecordOutput(), "[security] SECRET_KEY")
	setting.SecretKey = upstreamDefaultKey
	assert.ErrorContains(t, CheckRecordOutput(), "[security] SECRET_KEY")
	setting.SecretKey = "a-real-random-key"
	assert.NoError(t, CheckRecordOutput())
}

// TestSchemaV1BackwardCompatible pins the 16 required keys of schema v1 at 09d371e892 (S9 section 2, 007 Proposed):
// removing or changing one fails; a new optional property passes.
func TestSchemaV1BackwardCompatible(t *testing.T) {
	var s struct {
		Required             []string       `json:"required"`
		Properties           map[string]any `json:"properties"`
		AdditionalProperties *bool          `json:"additionalProperties"`
	}
	require.NoError(t, json.Unmarshal(SchemaV1, &s))
	pinned := map[string]string{
		"schema_version": `{"const":1}`, "id": `{"type":"integer"}`, "stable_id": `{"type":["string","null"]}`,
		"action": `{"type":"string"}`, "actor": `{"$ref":"#/$defs/entity"}`, "actor_credential": `{"type":"string"}`,
		"impersonator": `{"anyOf":[{"$ref":"#/$defs/entity"},{"type":"null"}]}`, "target": `{"$ref":"#/$defs/entity"}`,
		"scope": `{"$ref":"#/$defs/entity"}`, "origin": `{"enum":["ui","api","cli","system"]}`, "message": `{"type":"string"}`,
		"time": `{"type":"string","format":"date-time"}`, "before": `{}`, "after": `{}`, "metadata": `{"type":["object","null"]}`,
		"chain": `{"anyOf":[{"$ref":"#/$defs/chain"},{"type":"null"}]}`,
	}
	require.Len(t, pinned, 16)
	for k, want := range pinned {
		assert.Contains(t, s.Required, k)
		got, ok := s.Properties[k]
		require.True(t, ok, k)
		var w any
		require.NoError(t, json.Unmarshal([]byte(want), &w))
		assert.Equal(t, w, got, k)
	}
	require.NotNil(t, s.AdditionalProperties)
	assert.False(t, *s.AdditionalProperties)
}

var actionRecordTxWithTest = audit_model.Define("record_tx_with_test", "Touched {token} of {scope}.")

func TestRecordTxWith(t *testing.T) {
	prepare(t)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return RecordTxWith(ctx, nil, actionRecordTxWithTest, repoScope, map[string]any{"id": 1}, nil, map[string]any{"token": "ci"})
	}))
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has)
	md := audit_model.DecodeMetadata(e.Metadata)
	assert.Equal(t, "ci", md["token"])
	assert.NotNil(t, md["before"])
	assert.Contains(t, e.Message, "ci")
	err = db.WithTx(t.Context(), func(ctx context.Context) error {
		return RecordTxWith(ctx, nil, actionRecordTxWithTest, repoScope, nil, nil, map[string]any{"before": 1})
	})
	assert.Error(t, err)
}
