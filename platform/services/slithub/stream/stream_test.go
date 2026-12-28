// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package stream

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	stream_model "gitea.dev/models/slithub/stream"
	system_model "gitea.dev/models/system"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_pushrule "gitea.dev/services/slithub/pushrule"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type request struct {
	header http.Header
	body   []byte
	events []*structs.AuditEventV1
}

// receiver is an httptest server that records every delivery and answers code.
type receiver struct {
	mu   sync.Mutex
	code int
	reqs []request
	srv  *httptest.Server
}

func newRx(t *testing.T) *receiver {
	rx := &receiver{code: http.StatusOK}
	rx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var evs []*structs.AuditEventV1
		_ = json.Unmarshal(b, &evs)
		rx.mu.Lock()
		rx.reqs = append(rx.reqs, request{header: r.Header.Clone(), body: b, events: evs})
		code := rx.code
		rx.mu.Unlock()
		w.WriteHeader(code)
	}))
	t.Cleanup(rx.srv.Close)
	return rx
}

func (rx *receiver) last(t *testing.T) request {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	require.NotEmpty(t, rx.reqs)
	return rx.reqs[len(rx.reqs)-1]
}

func (rx *receiver) count() int {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	return len(rx.reqs)
}

func settings(siem bool, extra ...registry.Value) {
	vs := append([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "egress.siem_enabled", Value: siem}}, extra...)
	registry.Replace(vs)
}

func val(key string, v int64) registry.Value {
	return registry.Value{ScopeKind: registry.ScopeInstance, Key: key, Value: v}
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Security.AllowedHostList, "loopback"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(stream_model.Receiver), new(system_model.Notice)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	settings(true)
	t.Cleanup(func() { registry.Replace(nil) })
	transport = newTransport()
}

func admin(t *testing.T) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
}

func org(t *testing.T, id int64) *organization.Organization {
	return unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: id})
}

// rec records one event with the given scope and action.
func rec(t *testing.T, scope audit_model.EntityRef, action audit_model.Action) {
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, admin(t), action, scope, nil, map[string]any{"k": 1})
	}))
}

var userScope = audit_model.EntityRef{Type: audit_model.ScopeUser, ID: 2, Name: "user2"}

func create(t *testing.T, o *organization.Organization, url string, actions ...string) *structs.SlithubAuditStream {
	s, err := Create(t.Context(), admin(t), o, structs.SlithubCreateAuditStreamOption{URL: url, Actions: actions})
	require.NoError(t, err)
	return s
}

func load(t *testing.T, id int64) *stream_model.Receiver {
	r, err := stream_model.Load(t.Context(), id)
	require.NoError(t, err)
	require.NotNil(t, r)
	return r
}

// due makes a receiver due now, as the ticker would after its delay.
func due(t *testing.T, id int64) {
	r := load(t, id)
	r.NextAttemptUnix = 0
	require.NoError(t, stream_model.UpdateCols(t.Context(), r, "next_attempt_unix"))
}

func run(t *testing.T, id int64) {
	require.NoError(t, deliver(t.Context(), id))
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", action).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(slithub_audit.SchemaV1))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("urn:slithub:audit-event:v1", schema))
	sch, err := c.Compile("urn:slithub:audit-event:v1")
	require.NoError(t, err)
	return sch
}

func validateAll(t *testing.T, rx *receiver) {
	sch := compileSchema(t)
	rx.mu.Lock()
	defer rx.mu.Unlock()
	for _, r := range rx.reqs {
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(r.body))
		require.NoError(t, err)
		arr, ok := v.([]any)
		require.True(t, ok)
		for _, el := range arr {
			assert.NoError(t, sch.Validate(el))
		}
	}
}

func TestCreateValidation(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	for _, c := range []struct {
		url     string
		actions []string
		rule    string
	}{
		{"ftp://rx.example/", nil, "rule url:"},
		{"/relative", nil, "rule url:"},
		{"http://u:p@rx.example/", nil, "rule url_credentials:"},
		{"http://rx.example/", []string{"no_such_action"}, "rule actions:"},
	} {
		_, err := Create(ctx, admin(t), nil, structs.SlithubCreateAuditStreamOption{URL: c.url, Actions: c.actions})
		require.ErrorIs(t, err, util.ErrInvalidArgument, c.url)
		assert.Contains(t, err.Error(), c.rule)
	}
	settings(true, val(registry.KeyStreamMaxReceivers, 1))
	create(t, nil, "http://rx.example/a")
	_, err := Create(ctx, admin(t), nil, structs.SlithubCreateAuditStreamOption{URL: "http://rx.example/b"})
	require.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Contains(t, err.Error(), "rule max_receivers:")

	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of org3
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	_, err = Create(ctx, user2, nil, structs.SlithubCreateAuditStreamOption{URL: "http://rx.example/c"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = Create(ctx, user4, org(t, 3), structs.SlithubCreateAuditStreamOption{URL: "http://rx.example/c"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	s, err := Create(ctx, user2, org(t, 17), structs.SlithubCreateAuditStreamOption{URL: "http://rx.example/c"}) // owner of the parent group
	require.NoError(t, err)
	assert.Equal(t, "org3/org17", s.Group)
	_, err = Get(ctx, user2, org(t, 3), s.ID) // another scope's ID
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestDeliveryEnvelope(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, nil, rx.srv.URL+"/a")
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), s.Secret)
	assert.Equal(t, "active", s.Status)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	require.Equal(t, 1, rx.count())
	r := rx.last(t)
	assert.Equal(t, byte('['), r.body[0]) // a bare array also for one event
	require.Len(t, r.events, 1)
	for _, h := range []string{"X-Slithub-Receiver", "X-Slithub-Delivery", "X-Slithub-First-Seq", "X-Slithub-Last-Seq", "X-Slithub-Attempt", "X-Slithub-Timestamp", "X-Slithub-Signature"} {
		assert.NotEmpty(t, r.header.Get(h), h)
	}
	assert.Equal(t, "1", r.header.Get("X-Slithub-Schema-Version"))
	assert.Equal(t, "1", r.header.Get("X-Slithub-Attempt"))
	assert.Equal(t, "slithub-audit-stream/1", r.header.Get("User-Agent"))
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), r.header.Get("X-Slithub-Delivery"))
	for k := range r.header {
		assert.NotContains(t, strings.ToLower(k), "event", k) // no event-type header (C4 D22)
	}
	var ts int64
	require.NoError(t, json.Unmarshal([]byte(r.header.Get("X-Slithub-Timestamp")), &ts))
	assert.Equal(t, r.header.Get("X-Slithub-Signature"), Sign([]byte(s.Secret), ts, r.body))
	assert.NotEqual(t, r.header.Get("X-Slithub-Signature"), Sign([]byte(s.Secret), ts, append(r.body, ' ')))
	got := load(t, s.ID)
	assert.EqualValues(t, 1, got.DeliveredEvents)
	assert.Equal(t, r.events[0].Chain.Seq, got.CursorSeq)
	validateAll(t, rx)
}

func TestDeliveryRetrySameIDs(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	rx.code = http.StatusInternalServerError
	s := create(t, nil, rx.srv.URL)
	rec(t, userScope, audit_model.UserCreate)
	rec(t, userScope, audit_model.UserCreate)
	before := time.Now().Unix()
	run(t, s.ID)
	r := load(t, s.ID)
	assert.Equal(t, s.CursorSeq, r.CursorSeq)
	assert.Equal(t, 1, r.FailCount)
	assert.Equal(t, http.StatusInternalServerError, r.LastStatusCode)
	assert.Equal(t, "status 500", r.LastError)
	assert.GreaterOrEqual(t, r.NextAttemptUnix, before+10) // D5: retry_base_seconds x 2^0
	assert.Equal(t, "retrying", ToAPI(t.Context(), r).Status)
	first := rx.last(t)

	run(t, s.ID) // not due yet
	assert.Equal(t, 1, rx.count())
	due(t, s.ID)
	run(t, s.ID)
	second := rx.last(t)
	assert.Equal(t, first.header.Get("X-Slithub-Delivery"), second.header.Get("X-Slithub-Delivery"))
	assert.Equal(t, "2", second.header.Get("X-Slithub-Attempt"))
	require.Len(t, second.events, 2)
	for i := range first.events {
		assert.Equal(t, *first.events[i].StableID, *second.events[i].StableID)
	}
	assert.Equal(t, 2, load(t, s.ID).FailCount)
	assert.EqualValues(t, 20, retryDelay(2))

	rx.code = http.StatusOK
	due(t, s.ID)
	run(t, s.ID)
	r = load(t, s.ID)
	assert.Equal(t, 0, r.FailCount)
	assert.EqualValues(t, 2, r.DeliveredEvents)
	assert.Equal(t, second.events[1].Chain.Seq, r.CursorSeq)
	assert.Empty(t, r.LastError)
}

func TestPauseAndResume(t *testing.T) {
	prepare(t)
	settings(true, val(registry.KeyStreamPauseAfterFailures, 2))
	rx := newRx(t)
	rx.code = http.StatusServiceUnavailable
	s := create(t, nil, rx.srv.URL)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	due(t, s.ID)
	run(t, s.ID)
	r := load(t, s.ID)
	assert.True(t, r.Paused)
	assert.Equal(t, "paused", ToAPI(t.Context(), r).Status)
	assert.EqualValues(t, 1, countEvents(t, ActionPause))
	assert.EqualValues(t, 1, system_model.CountNotices(t.Context()))
	due(t, s.ID)
	run(t, s.ID) // paused: no attempt
	assert.Equal(t, 2, rx.count())

	cursor := r.CursorSeq
	rx.code = http.StatusOK
	_, err := Update(t.Context(), admin(t), nil, s.ID, structs.SlithubEditAuditStreamOption{Active: new(true)})
	require.NoError(t, err)
	r = load(t, s.ID)
	assert.False(t, r.Paused)
	assert.Equal(t, cursor, r.CursorSeq) // the resume keeps the cursor
	run(t, s.ID)
	assert.Equal(t, 3, rx.count())

	_, err = Update(t.Context(), admin(t), nil, s.ID, structs.SlithubEditAuditStreamOption{Active: new(false)})
	require.NoError(t, err)
	rec(t, userScope, audit_model.UserCreate)
	_, err = Update(t.Context(), admin(t), nil, s.ID, structs.SlithubEditAuditStreamOption{Active: new(true)})
	require.NoError(t, err)
	head, err := slithub_audit_model.HeadSeq(t.Context())
	require.NoError(t, err)
	assert.Equal(t, head, load(t, s.ID).CursorSeq) // the head after the activation's own update event
}

func TestGroupFilter(t *testing.T) {
	prepare(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	rx := newRx(t)
	s := create(t, org(t, 3), rx.srv.URL)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 6, Name: "org6"}, audit_model.UserCreate)
	rec(t, userScope, audit_model.UserCreate)
	rec(t, audit.ScopeSystem(), audit_model.UserCreate)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 23, Name: "org17/big_test_public_4"}, audit_model.UserCreate)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 17, Name: "org17"}, audit_model.UserCreate)
	run(t, s.ID)
	var names []string
	for _, e := range rx.last(t).events {
		names = append(names, e.Scope.Name)
	}
	assert.Equal(t, []string{"org17/big_test_public_4", "org17"}, names)
	head, err := slithub_audit_model.HeadSeq(t.Context())
	require.NoError(t, err)
	assert.Equal(t, head, load(t, s.ID).CursorSeq)
}

func TestStreamCarriesGitEvent(t *testing.T) {
	prepare(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	inst, grp := newRx(t), newRx(t)
	si := create(t, nil, inst.srv.URL)
	sg := create(t, org(t, 3), grp.srv.URL)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 23, Name: "org17/big_test_public_4"}, slithub_pushrule.ActionPushReject)
	run(t, si.ID)
	run(t, sg.ID)
	for _, rx := range []*receiver{inst, grp} {
		found := false
		for _, e := range rx.last(t).events {
			found = found || e.Action == "push_reject"
		}
		assert.True(t, found)
	}
	validateAll(t, inst)
}

func TestActionsFilter(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, nil, rx.srv.URL, string(slithub_pushrule.ActionPushReject))
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	assert.Equal(t, 0, rx.count())
	head, err := slithub_audit_model.HeadSeq(t.Context())
	require.NoError(t, err)
	assert.Equal(t, head, load(t, s.ID).CursorSeq) // filtered events advance the cursor
	rec(t, userScope, slithub_pushrule.ActionPushReject)
	run(t, s.ID)
	require.Len(t, rx.last(t).events, 1)
	assert.Equal(t, "push_reject", rx.last(t).events[0].Action)
}

func TestSkip(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, nil, rx.srv.URL)
	rec(t, userScope, audit_model.UserCreate)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = 1000 WHERE action = ?", audit_model.UserCreate)
	require.NoError(t, err)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	assert.EqualValues(t, 1, countEvents(t, ActionSkip))
	assert.Len(t, rx.last(t).events, 2) // the new event and the skip event; the backdated one is gone

	// pruned sequence numbers
	_, err = Update(t.Context(), admin(t), nil, s.ID, structs.SlithubEditAuditStreamOption{Active: new(false)})
	require.NoError(t, err)
	r := load(t, s.ID)
	cursor := r.CursorSeq
	rec(t, userScope, audit_model.UserCreate)
	_, err = slithub_audit_model.PruneBefore(t.Context(), timeutil.TimeStamp(time.Now().Unix()+10))
	require.NoError(t, err)
	r.Active = true
	require.NoError(t, stream_model.UpdateCols(t.Context(), r, "active")) // reactivate without moving the cursor
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	assert.EqualValues(t, 1, countEvents(t, ActionSkip)) // the prune removed the first skip event too; this is the new one
	assert.Greater(t, load(t, s.ID).CursorSeq, cursor)
}

func TestDeletedGroupDeactivates(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, org(t, 3), rx.srv.URL)
	r := load(t, s.ID)
	r.OwnerID = 999999
	require.NoError(t, stream_model.UpdateCols(t.Context(), r, "owner_id"))
	run(t, s.ID)
	r = load(t, s.ID)
	assert.False(t, r.Active)
	assert.Equal(t, "group deleted", r.LastError)
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", ActionUpdate).Find(&evs))
	require.Len(t, evs, 1)
	assert.EqualValues(t, -1, evs[0].ActorID)
	assert.Equal(t, "(audit-stream)", evs[0].ActorName)
}

func TestSwitchOff(t *testing.T) {
	prepare(t)
	settings(false)
	rx := newRx(t)
	s := create(t, nil, rx.srv.URL)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	r := load(t, s.ID)
	assert.Equal(t, 0, rx.count())
	assert.Equal(t, "denied by egress policy: outbound destination is switched off: siem (egress.siem_enabled)", r.LastError)
	assert.Equal(t, 0, r.LastStatusCode)
	assert.Equal(t, 1, r.FailCount)
}

func TestSecretAtRest(t *testing.T) {
	prepare(t)
	s := create(t, nil, "http://rx.example/")
	r := load(t, s.ID)
	assert.NotEqual(t, s.Secret, r.SecretEncrypted)
	plain, err := secret.DecryptSecret(setting.SecretKey, r.SecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, s.Secret, plain)
	rot, err := RotateSecret(t.Context(), admin(t), nil, s.ID)
	require.NoError(t, err)
	assert.NotEqual(t, s.Secret, rot.Secret)
	got, err := Get(t.Context(), admin(t), nil, s.ID)
	require.NoError(t, err)
	assert.Empty(t, got.Secret)
}

func TestBatchLimits(t *testing.T) {
	prepare(t)
	settings(true, val(registry.KeyStreamBatchMaxEvents, 2))
	rx := newRx(t)
	s := create(t, nil, rx.srv.URL)
	for range 3 {
		rec(t, userScope, audit_model.UserCreate)
	}
	run(t, s.ID)
	require.Equal(t, 2, rx.count())
	assert.Len(t, rx.reqs[0].events, 2)
	assert.Len(t, rx.reqs[1].events, 1)

	settings(true, val(registry.KeyStreamBatchMaxBytes, 1024))
	rec(t, userScope, audit_model.UserCreate)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	for _, r := range rx.reqs[2:] {
		assert.True(t, len(r.events) == 1 || len(r.body) <= 1024)
	}
	assert.GreaterOrEqual(t, rx.count(), 4)
}

func TestManagementAudit(t *testing.T) {
	prepare(t)
	s := create(t, org(t, 3), "http://rx.example/")
	_, err := Update(t.Context(), admin(t), org(t, 3), s.ID, structs.SlithubEditAuditStreamOption{URL: new("http://rx.example/b")})
	require.NoError(t, err)
	_, err = Update(t.Context(), admin(t), org(t, 3), s.ID, structs.SlithubEditAuditStreamOption{URL: new("http://rx.example/b")}) // no change
	require.NoError(t, err)
	_, err = RotateSecret(t.Context(), admin(t), org(t, 3), s.ID)
	require.NoError(t, err)
	require.NoError(t, Delete(t.Context(), admin(t), org(t, 3), s.ID))
	for _, a := range []audit_model.Action{ActionCreate, ActionUpdate, ActionSecretRotate, ActionDelete} {
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", a).Find(&evs))
		require.Len(t, evs, 1, a)
		assert.Equal(t, audit_model.ScopeOrganization, evs[0].ScopeType, a)
		assert.Contains(t, evs[0].Metadata, `"id":`, a)
		assert.NotContains(t, evs[0].Metadata, s.Secret, a)
	}
	_, err = Get(t.Context(), admin(t), org(t, 3), s.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

// redirectTo answers every delivery with code and a Location on another server.
func redirectTo(t *testing.T, code int, target string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target)
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testRedirectNotFollowed(t *testing.T, code int) {
	prepare(t)
	other := newRx(t)
	srv := redirectTo(t, code, other.srv.URL)
	s := create(t, nil, srv.URL)
	rec(t, userScope, audit_model.UserCreate)
	run(t, s.ID)
	assert.Equal(t, 0, other.count())
	r := load(t, s.ID)
	assert.Equal(t, 1, r.FailCount)
	assert.Equal(t, code, r.LastStatusCode)
}

func TestRedirect307NotFollowed(t *testing.T) {
	t.Run("S9 a receiver that answers 307 to another host is not followed", func(t *testing.T) {
		testRedirectNotFollowed(t, http.StatusTemporaryRedirect)
	})
	t.Run("S9 a receiver that answers 302 to another host is not followed", func(t *testing.T) {
		testRedirectNotFollowed(t, http.StatusFound)
	})
}

// S9 last_error of an egress denial names no address
func TestEgressDenialLastErrorNamesNoAddress(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.Security.AllowedHostList, "external")()
	transport = newTransport()
	rx := newRx(t)
	s := create(t, org(t, 3), rx.srv.URL)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 3, Name: "org3"}, audit_model.UserCreate)
	run(t, s.ID)
	r := load(t, s.ID)
	assert.Equal(t, 0, rx.count())
	assert.Equal(t, "egress denied (rule egress)", r.LastError)
	assert.NotContains(t, r.LastError, "127.0.0.1")
}

// S9 a receiver audit event records scheme and host and marks a changed path and query
func TestReceiverAuditURLSchemeAndHost(t *testing.T) {
	prepare(t)
	s := create(t, org(t, 3), "http://rx.example:8080/a/secret-path?token=x")
	_, err := Update(t.Context(), admin(t), org(t, 3), s.ID, structs.SlithubEditAuditStreamOption{URL: new("http://rx.example:8080/b?token=y")})
	require.NoError(t, err)
	require.NoError(t, Delete(t.Context(), admin(t), org(t, 3), s.ID))
	for _, a := range []audit_model.Action{ActionCreate, ActionUpdate, ActionDelete} {
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", a).Find(&evs))
		require.Len(t, evs, 1, a)
		assert.Contains(t, evs[0].Metadata, `"url":"http://rx.example:8080"`, a)
		assert.NotContains(t, evs[0].Metadata, "secret-path", a)
		assert.NotContains(t, evs[0].Metadata, "token=", a)
		if a == ActionUpdate {
			assert.Equal(t, 2, strings.Count(evs[0].Metadata, `"url_path":"changed"`))
			assert.Equal(t, 2, strings.Count(evs[0].Metadata, `"url_query":"changed"`))
		}
	}
}

// S9 a group receiver pauses when its creator is no longer an owner
func TestGroupReceiverPausesWhenCreatorLostOwner(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, org(t, 3), rx.srv.URL)
	for _, createdBy := range []int64{4, 0, 999999} { // a member, no creator, a deleted account
		r := load(t, s.ID)
		r.CreatedBy, r.Paused = createdBy, false
		require.NoError(t, stream_model.UpdateCols(t.Context(), r, "created_by", "paused"))
		rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 3, Name: "org3"}, audit_model.UserCreate)
		run(t, s.ID)
		r = load(t, s.ID)
		assert.True(t, r.Paused, createdBy)
		assert.Equal(t, "rule stream_owner: the creator of this receiver is no longer an owner of its scope", r.LastError)
	}
	assert.Equal(t, 0, rx.count())
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", ActionPause).Find(&evs))
	require.Len(t, evs, 3)
	assert.Equal(t, audit_model.ScopeOrganization, evs[0].ScopeType)
}

// S9 a resume sets created_by to the resumer
func TestResumeSetsCreatedBy(t *testing.T) {
	prepare(t)
	rx := newRx(t)
	s := create(t, org(t, 3), rx.srv.URL)
	r := load(t, s.ID)
	r.CreatedBy = 4
	require.NoError(t, stream_model.UpdateCols(t.Context(), r, "created_by"))
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 3, Name: "org3"}, audit_model.UserCreate)
	run(t, s.ID)
	require.True(t, load(t, s.ID).Paused)

	_, err := Update(t.Context(), admin(t), org(t, 3), s.ID, structs.SlithubEditAuditStreamOption{Active: new(true)})
	require.NoError(t, err)
	r = load(t, s.ID)
	assert.False(t, r.Paused)
	assert.EqualValues(t, 1, r.CreatedBy)
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", ActionUpdate).Find(&evs))
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, `"created_by":4`)
	assert.Contains(t, evs[0].Metadata, `"created_by":1`)
	run(t, s.ID)
	assert.Positive(t, rx.count())
}

// S9 pause and skip events of a group receiver carry the organisation scope
func TestGroupPauseAndSkipEventsOrgScope(t *testing.T) {
	prepare(t)
	settings(true, val(registry.KeyStreamPauseAfterFailures, 1))
	rx := newRx(t)
	rx.code = http.StatusServiceUnavailable
	s := create(t, org(t, 3), rx.srv.URL)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 3, Name: "org3"}, audit_model.UserCreate)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = 1000 WHERE action = ?", audit_model.UserCreate)
	require.NoError(t, err)
	rec(t, audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: 3, Name: "org3"}, audit_model.UserCreate)
	run(t, s.ID)
	for _, a := range []audit_model.Action{ActionSkip, ActionPause} {
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", a).Find(&evs))
		require.Len(t, evs, 1, a)
		assert.Equal(t, audit_model.ScopeOrganization, evs[0].ScopeType, a)
		assert.EqualValues(t, 3, evs[0].ScopeID, a)
	}
}
