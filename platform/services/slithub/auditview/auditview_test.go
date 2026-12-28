// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	_ "gitea.dev/services/slithub/signin" // defines user_login and user_signin (X10b item 11)

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var repoScope = audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: 4, Name: "user5/repo4"}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Export)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func record(t *testing.T, doer *user_model.User, scope audit_model.EntityRef, n int) {
	for range n {
		require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
			return slithub_audit.RecordTx(ctx, doer, audit_model.RepositoryCreate, scope, nil, "changed")
		}))
	}
}

func TestCatalogueComplete(t *testing.T) {
	all := Catalogue("")
	assert.Len(t, all, len(audit_model.AllActions()))
	for _, a := range all {
		assert.NotEmpty(t, a.Views, a.Type)
		assert.NotEmpty(t, a.Category, a.Type)
		if strings.HasPrefix(a.Type, "system:") {
			assert.Equal(t, []string{ViewInstance}, a.Views, a.Type)
		}
	}
	for _, a := range Catalogue(ViewUser) {
		assert.NotEqual(t, "system:startup", a.Type)
	}
	assert.True(t, inView(ViewUser, string(ActionAuditEventsExport), false))
	assert.Equal(t, viewsUser, viewsOf("user_signin")) // defined in services/slithub/signin
	assert.Equal(t, viewsUser, viewsOf("user_prohibit_login_set"))
	assert.Equal(t, viewsUser, viewsOf("user_purge_start"))
	assert.Equal(t, viewsUser, viewsOf("gpg_key_revoke"))
	assert.Equal(t, viewsProject, viewsOf("status_check_source_set")) // defined in services/slithub/checksource
	assert.Equal(t, ViewProject, narrowest(viewsOf("status_check_source_set")))
	assert.Equal(t, "status", category("status_check_source_set"))
	assert.False(t, inView(ViewProject, "system:startup", false))
	assert.True(t, inView(ViewProject, "repository", true))
	assert.Nil(t, Catalogue("nope"))
}

func TestResolve(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, u2, u4, u5 := user(t, 1), user(t, 2), user(t, 4), user(t, 5)

	_, err := Resolve(ctx, admin, &Filter{View: ViewInstance})
	require.NoError(t, err)
	_, err = Resolve(ctx, u2, &Filter{View: ViewInstance})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	// org3: user2 owns it, user4 is a member, user5 is neither
	opts, err := Resolve(ctx, u2, &Filter{View: ViewGroup, ScopeID: 3})
	require.NoError(t, err)
	assert.Zero(t, opts.ActorID)
	assert.NotNil(t, opts.SlithubCond)
	opts, err = Resolve(ctx, u4, &Filter{View: ViewGroup, ScopeID: 3})
	require.NoError(t, err)
	assert.EqualValues(t, 4, opts.ActorID)
	opts, err = Resolve(ctx, u4, &Filter{View: ViewGroup, ScopeID: 3, ActorID: 2})
	require.NoError(t, err)
	assert.EqualValues(t, -1, opts.ActorID)
	_, err = Resolve(ctx, u5, &Filter{View: ViewGroup, ScopeID: 3})
	assert.ErrorIs(t, err, util.ErrNotExist)

	// repo2 is user2's private repository, repo1 is public
	opts, err = Resolve(ctx, u2, &Filter{View: ViewProject, ScopeID: 2})
	require.NoError(t, err)
	assert.Zero(t, opts.ActorID)
	_, err = Resolve(ctx, u5, &Filter{View: ViewProject, ScopeID: 2})
	assert.ErrorIs(t, err, util.ErrNotExist)
	opts, err = Resolve(ctx, u5, &Filter{View: ViewProject, ScopeID: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 5, opts.ActorID)

	_, err = Resolve(ctx, u5, &Filter{View: ViewUser, ScopeID: 2})
	assert.ErrorIs(t, err, util.ErrNotExist)
	opts, err = Resolve(ctx, u5, &Filter{View: ViewUser, ScopeID: 5, ActorID: 2})
	require.NoError(t, err)
	assert.EqualValues(t, -1, opts.ActorID)

	_, err = Resolve(ctx, u2, &Filter{View: ViewProject, ScopeID: 2, Action: "system:startup"})
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	_, err = Resolve(ctx, admin, &Filter{View: ViewInstance, Since: 2, Until: 1})
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	_, err = Resolve(ctx, nil, &Filter{View: ViewInstance})
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestListKeyset(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	record(t, admin, repoScope, 5)
	f := &Filter{View: ViewInstance}
	var seen []int64
	var cursor int64
	for i := 0; i < 10; i++ {
		evs, total, next, err := List(t.Context(), admin, f, cursor, 1, 2)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, total, int64(5))
		for _, e := range evs {
			seen = append(seen, e.ID)
		}
		if i == 0 {
			record(t, admin, repoScope, 1) // written while paging: never shifts a later page
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	assert.Len(t, seen, 5)
	slices.Sort(seen)
	assert.Len(t, slices.Compact(seen), 5)
}

func TestFindChained(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	record(t, admin, repoScope, 3)
	opts := &audit_model.EventSearchOptions{}
	desc, chain, err := slithub_audit_model.FindChained(t.Context(), opts, 0, 0, false, 10, 0)
	require.NoError(t, err)
	require.Len(t, desc, 3)
	assert.Greater(t, chain[desc[0].ID].Seq, chain[desc[2].ID].Seq)
	asc, chain2, err := slithub_audit_model.FindChained(t.Context(), opts, 0, chain[desc[2].ID].Seq, true, 10, 0)
	require.NoError(t, err)
	require.Len(t, asc, 2)
	assert.Less(t, chain2[asc[0].ID].Seq, chain2[asc[1].ID].Seq)
	before, _, err := slithub_audit_model.FindChained(t.Context(), opts, chain[desc[0].ID].Seq, 0, false, 10, 0)
	require.NoError(t, err)
	assert.Len(t, before, 2)
	n, err := slithub_audit_model.CountChained(t.Context(), opts)
	require.NoError(t, err)
	assert.EqualValues(t, 3, n)
}

func TestExportCSV(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	record(t, admin, repoScope, 3)
	var buf bytes.Buffer
	var started int64 = -1
	id, err := Export(t.Context(), admin, &Filter{View: ViewInstance, Action: string(audit_model.RepositoryCreate)}, FormatCSV, &buf, func(total int64) { started = total })
	require.NoError(t, err)
	assert.Zero(t, id)
	assert.EqualValues(t, 3, started)
	rows, err := csv.NewReader(&buf).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 4)
	assert.Equal(t, csvHeader, rows[0])
	assert.Less(t, rows[1][28], rows[3][28]) // ascending chain.seq
	n, err := db.GetEngine(t.Context()).Where("action = ?", ActionAuditEventsExport).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

// failingWriter accepts the first Write; the second cancels the request context and fails, as a client that went away.
type failingWriter struct {
	cancel context.CancelFunc
	writes int
}

func (w *failingWriter) Write(b []byte) (int, error) {
	w.writes++
	if w.writes > 1 {
		w.cancel()
		return 0, io.ErrClosedPipe
	}
	return len(b), nil
}

// TestExportRecordsOnWriteError checks that a synchronous export cut short by a write error records the rows written (X9-04).
func TestExportRecordsOnWriteError(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	record(t, admin, repoScope, 3)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &failingWriter{cancel: cancel}
	id, err := Export(ctx, admin, &Filter{View: ViewInstance, Action: string(audit_model.RepositoryCreate)}, FormatJSONL, w, func(int64) {})
	require.NoError(t, err)
	assert.Zero(t, id)
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", ActionAuditEventsExport).Find(&es))
	require.Len(t, es, 1)
	after := audit_model.DecodeMetadata(es[0].Metadata)["after"].(map[string]any)
	assert.EqualValues(t, 1, after["count"])
}

func TestExportBackground(t *testing.T) {
	prepare(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportSyncLimit, Value: int64(1)}})
	t.Cleanup(test.MockVariableValue(&setting.AppDataPath, t.TempDir()))
	u5 := user(t, 5)
	record(t, u5, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: 5, Name: "user5"}, 2)

	id, err := Export(t.Context(), u5, &Filter{View: ViewUser, ScopeID: 5}, FormatJSONL, nil, func(int64) { t.Fatal("written at once") })
	require.NoError(t, err)
	require.Positive(t, id)
	_, _, err = Download(t.Context(), u5, id)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)

	assert.Nil(t, handleExport(id))
	e, err := slithub_audit_model.GetExport(t.Context(), id)
	require.NoError(t, err)
	assert.Equal(t, slithub_audit_model.ExportDone, e.Status)
	assert.EqualValues(t, 2, e.EventCount)
	path, format, err := Download(t.Context(), u5, id)
	require.NoError(t, err)
	assert.Equal(t, FormatJSONL, format)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Len(t, strings.Split(strings.TrimSpace(string(b)), "\n"), 2)
	_, _, err = Download(t.Context(), user(t, 2), id)
	assert.ErrorIs(t, err, util.ErrNotExist)

	// after audit.export_keep_hours the row and the file are gone
	_, err = db.GetEngine(t.Context()).ID(id).Cols("created_unix").Update(&slithub_audit_model.Export{CreatedUnix: time.Now().Add(-48 * time.Hour).Unix()})
	require.NoError(t, err)
	_, _, err = Download(t.Context(), u5, id)
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = os.Stat(path)
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

func TestListAPIRateLimit(t *testing.T) {
	prepare(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAuditAPILimit, Value: int64(2)}})
	u2 := user(t, 2)
	f := &Filter{View: ViewProject, ScopeID: 2}
	for range 2 {
		_, _, _, err := ListAPI(t.Context(), u2, "192.0.2.1:1", f, 0, 1, 10)
		require.NoError(t, err)
	}
	_, _, _, err := ListAPI(t.Context(), u2, "192.0.2.1:1", f, 0, 1, 10)
	var re *slithub_ratelimit.RefusedError
	require.ErrorAs(t, err, &re)
	assert.Contains(t, re.Error(), "ratelimit.audit_api")
}

// TestCSVRowNeutralisesFormulas: BR-GOV-02-016 #5 an audit CSV cell that starts with = + - or @ is neutralised.
func TestCSVRowNeutralisesFormulas(t *testing.T) {
	ts := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	v := &structs.AuditEventV1{
		ID: 7, Time: ts, Message: "@x",
		Actor: structs.AuditEntity{Name: "=cmd"}, Target: structs.AuditEntity{Name: "+x"}, Scope: structs.AuditEntity{Name: "-x"},
	}
	row := csvRow(v)
	assert.Equal(t, "7", row[0])
	assert.Equal(t, "'=cmd", row[1])
	assert.Equal(t, "'-x", row[2])
	assert.Equal(t, "'+x", row[3])
	assert.Equal(t, ts.Format(time.RFC3339), row[5])
	assert.Equal(t, "'@x", row[23])
}

// TestExportQueueCap: BR-GOV-02-016 #7 a requester past the queued-export cap is refused.
func TestExportQueueCap(t *testing.T) {
	prepare(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportSyncLimit, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportMaxQueued, Value: int64(2)},
	})
	t.Cleanup(test.MockVariableValue(&setting.AppDataPath, t.TempDir()))
	t.Cleanup(test.MockVariableValue(&exportQueue, nil))
	for _, id := range []int64{5, 2} {
		record(t, user(t, id), audit_model.EntityRef{Type: audit_model.ScopeUser, ID: id, Name: user(t, id).Name}, 2)
	}
	u5 := user(t, 5)
	f := &Filter{View: ViewUser, ScopeID: 5}
	for range 2 {
		id, err := Export(t.Context(), u5, f, FormatJSONL, nil, func(int64) { t.Fatal("written at once") })
		require.NoError(t, err)
		require.Positive(t, id)
	}
	_, err := Export(t.Context(), u5, f, FormatJSONL, nil, func(int64) { t.Fatal("written at once") })
	assert.ErrorIs(t, err, ErrExportQueueFull)
	assert.ErrorContains(t, err, "rule audit.export_max_queued")
	id, err := Export(t.Context(), user(t, 2), &Filter{View: ViewUser, ScopeID: 2}, FormatJSONL, nil, func(int64) { t.Fatal("written at once") })
	require.NoError(t, err)
	assert.Positive(t, id, "another requester")
}

// TestExportQueueCapParallel: BR-GOV-02-016 #8 parallel exports of one requester cannot pass audit.export_max_queued.
func TestExportQueueCapParallel(t *testing.T) {
	prepare(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportSyncLimit, Value: int64(0)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportMaxQueued, Value: int64(2)},
	})
	t.Cleanup(test.MockVariableValue(&setting.AppDataPath, t.TempDir()))
	t.Cleanup(test.MockVariableValue(&exportQueue, nil))
	u2 := user(t, 2)
	record(t, u2, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: 2, Name: u2.Name}, 1)
	f := &Filter{View: ViewUser, ScopeID: 2}

	const callers = 10
	errs := make([]error, callers)
	ids := make([]int64, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			ids[i], errs[i] = Export(t.Context(), u2, f, FormatJSONL, nil, func(int64) {})
		})
	}
	wg.Wait()
	ok, full := 0, 0
	for i := range callers {
		switch {
		case errs[i] == nil && ids[i] > 0:
			ok++
		case errors.Is(errs[i], ErrExportQueueFull):
			full++
		default:
			t.Errorf("caller %d: id %d, error %v", i, ids[i], errs[i])
		}
	}
	assert.Equal(t, 2, ok, "exactly audit.export_max_queued exports are queued")
	assert.Equal(t, callers-2, full, "the others are refused")
	open, err := slithub_audit_model.CountOpenExports(t.Context(), 2)
	require.NoError(t, err)
	assert.EqualValues(t, 2, open)
}

// TestDownloadRechecksAccess: BR-GOV-02-016 #6 a requester who lost the group role cannot download a finished
// background export.
func TestDownloadRechecksAccess(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditExportSyncLimit, Value: int64(1)}})
	t.Cleanup(test.MockVariableValue(&setting.AppDataPath, t.TempDir()))
	t.Cleanup(test.MockVariableValue(&exportQueue, nil))
	user1, user2 := user(t, 1), user(t, 2)
	org := &organization.Organization{Name: "x10-export-org"}
	require.NoError(t, organization.CreateOrganization(ctx, org, user1))
	owners, err := org.GetOwnerTeam(ctx)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, owners, user2))
	readers := &organization.Team{OrgID: org.ID, Name: "readers", AccessMode: perm.AccessModeRead}
	require.NoError(t, org_service.NewTeam(ctx, readers))
	require.NoError(t, org_service.AddTeamMember(ctx, readers, user2))
	orgRef := audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: org.ID, Name: org.Name}
	record(t, user1, orgRef, 2)

	f := &Filter{View: ViewGroup, ScopeID: org.ID}
	id, err := Export(ctx, user2, f, FormatJSONL, io.Discard, func(int64) { t.Fatal("written at once") })
	require.NoError(t, err)
	require.Positive(t, id)
	require.Nil(t, handleExport(id))
	_, _, err = Download(ctx, user2, id)
	require.NoError(t, err)

	// case 1: demoted, still a member: the view became own-only
	require.NoError(t, org_service.RemoveTeamMember(ctx, owners, user2))
	member, err := organization.IsOrganizationMember(ctx, org.ID, user2.ID)
	require.NoError(t, err)
	require.True(t, member)
	_, _, err = Download(ctx, user2, id)
	assert.ErrorIs(t, err, util.ErrNotExist)

	// case 2: a member at export time keeps access
	record(t, user2, orgRef, 2)
	id2, err := Export(ctx, user2, &Filter{View: ViewGroup, ScopeID: org.ID}, FormatJSONL, io.Discard, func(int64) { t.Fatal("written at once") })
	require.NoError(t, err)
	require.Positive(t, id2)
	require.Nil(t, handleExport(id2))
	_, _, err = Download(ctx, user2, id2)
	require.NoError(t, err)

	// case 3: removed from the organisation
	require.NoError(t, org_service.RemoveTeamMember(ctx, readers, user2))
	_, _, err = Download(ctx, user2, id2)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestLegacySignInFilter(t *testing.T) {
	t.Run("BR-GOV-02-002 #5 the own log filtered on user_login also lists sign-ins recorded as user_signin", func(t *testing.T) {
		prepare(t)
		u5 := user(t, 5)
		scope := audit_model.EntityRef{Type: audit_model.ScopeUser, ID: u5.ID, Name: u5.Name}
		for _, a := range []audit_model.Action{"user_signin", "user_login", audit_model.RepositoryCreate} {
			require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
				return slithub_audit.RecordTx(ctx, u5, a, scope, nil, nil)
			}))
		}
		evs, total, _, err := List(t.Context(), u5, &Filter{View: ViewUser, ScopeID: u5.ID, Action: "user_login"}, 0, 1, 10)
		require.NoError(t, err)
		assert.EqualValues(t, 2, total)
		var actions []string
		for _, e := range evs {
			actions = append(actions, e.Action)
		}
		assert.ElementsMatch(t, []string{"user_login", "user_signin"}, actions)
	})
}
