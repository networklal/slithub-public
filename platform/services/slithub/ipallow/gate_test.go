// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ipallow

import (
	"context"
	"sync/atomic"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/grouprole"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

const (
	org3     = 3  // owned by user 2
	sub17    = 17 // a subgroup of org 3 in the test tree
	inside   = "192.0.2.7"
	outside  = "198.51.100.7"
	listCIDR = "192.0.2.0/24"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_ipallow_model.Entry)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	grouptree.Replace([]grouptree.Node{{OrgID: sub17, ParentID: org3, Segment: "org17", Depth: 2}}, map[int64]string{org3: "org3"}, nil)
	ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		grouptree.Replace(nil, nil, nil)
		ResetCache()
	})
}

func load(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

// memberNotOwner is a non-administrator member of org 3 that does not own it.
func memberNotOwner(t *testing.T, ctx context.Context) *user_model.User {
	for id := int64(2); id < 40; id++ {
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil || u.IsAdmin || !u.IsIndividual() {
			continue
		}
		m, _ := grouprole.IsMember(ctx, u, org3)
		o, _ := grouprole.IsOwner(ctx, u, org3)
		if m && !o {
			return u
		}
	}
	t.Fatal("no member of org 3 that is not an owner")
	return nil
}

func add(t *testing.T, ownerID int64, cidr string) *slithub_ipallow_model.Entry {
	e, err := Add(t.Context(), load(t, 1), ownerID, cidr, "")
	require.NoError(t, err)
	return e
}

func at(addr string) context.Context { return WithAddr(context.Background(), addr) }

func TestRefuseOutside(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	assert.True(t, Refused(at(outside), org3, load(t, 2), "/org3"), "BR-ORG-04-018 #1 an outside address is refused")
	assert.True(t, Refused(at(outside+":5555"), org3, load(t, 2), ""), "with a port")
}

func TestAllowInside(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	assert.False(t, Refused(at(inside), org3, load(t, 2), ""))
	assert.False(t, Refused(at(outside), 6, load(t, 2), ""), "another organisation without a list is not restricted")
}

func TestInstanceRangesAllowedInAddition(t *testing.T) {
	prepare(t)
	add(t, 0, "198.51.100.0/24")
	assert.False(t, Refused(at(outside), org3, load(t, 2), ""), "an instance range alone never restricts")
	assert.False(t, Refused(at("203.0.113.9"), org3, nil, ""), "not even an address outside it")
	add(t, org3, listCIDR)
	assert.False(t, Refused(at(outside), org3, load(t, 2), ""), "#7 the instance range is allowed in addition")
	assert.True(t, Refused(at("203.0.113.9"), org3, load(t, 2), ""), "an address in neither list is refused")
}

func TestEveryListOnPathMustAllow(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	add(t, sub17, "192.0.2.128/25")
	assert.True(t, Refused(at(inside), sub17, load(t, 2), ""), "in the parent list only")
	assert.False(t, Refused(at("192.0.2.200"), sub17, load(t, 2), ""), "in both lists")
	assert.True(t, Refused(at(outside), sub17, load(t, 2), ""), "a subgroup without its own entries still has the parent list on its path")
}

func TestParentNarrowsAfterSubgroupSaved(t *testing.T) {
	prepare(t)
	p1 := add(t, org3, "192.0.2.7/32")
	add(t, org3, listCIDR)
	add(t, sub17, "192.0.2.7/32")
	assert.False(t, Refused(at(inside), sub17, load(t, 2), ""))
	_, err := Remove(t.Context(), load(t, 1), org3, p1.ID)
	require.NoError(t, err)
	assert.False(t, Refused(at(inside), sub17, load(t, 2), ""), "the parent /24 still holds it")
	for _, e := range mustList(t, org3) {
		_, err := Remove(t.Context(), load(t, 1), org3, e.ID)
		require.NoError(t, err)
	}
	add(t, org3, "198.51.100.0/24")
	assert.True(t, Refused(at(inside), sub17, load(t, 2), ""), "#13 the parent no longer holds the range: refused at the next request")
}

func mustList(t *testing.T, ownerID int64) []*slithub_ipallow_model.Entry {
	l, err := slithub_ipallow_model.List(t.Context(), ownerID)
	require.NoError(t, err)
	return l
}

func TestSubgroupSaveHelpRefusesWider(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	_, err := Add(t.Context(), load(t, 2), sub17, "198.51.100.0/24", "")
	e, ok := AsError(err)
	require.True(t, ok, "%v", err)
	assert.Equal(t, RuleNarrow, e.Rule, "#8")
	assert.Contains(t, e.Msg, "rule ip_allow_narrow")
	_, err = Add(t.Context(), load(t, 2), sub17, "192.0.2.128/25", "")
	assert.NoError(t, err, "a range inside the parent list, by an owner of the parent")
}

func TestRejectSlashZero(t *testing.T) {
	prepare(t)
	for _, c := range []string{"0.0.0.0/0", "::/0"} {
		_, err := Add(t.Context(), load(t, 2), org3, c, "")
		e, ok := AsError(err)
		require.True(t, ok, c)
		assert.Equal(t, RuleTooBroad, e.Rule, "#5 %s", c)
	}
	for c, rule := range map[string]string{"nonsense": RuleInvalid, "1.2.3.4, 5.6.7.8": RuleInvalid, "": RuleInvalid} {
		_, err := Add(t.Context(), load(t, 2), org3, c, "")
		e, ok := AsError(err)
		require.True(t, ok, c)
		assert.Equal(t, rule, e.Rule, c)
	}
	long := make([]byte, descriptionWidth+1)
	for i := range long {
		long[i] = 'a'
	}
	_, err := Add(t.Context(), load(t, 2), org3, listCIDR, string(long))
	e, _ := AsError(err)
	require.NotNil(t, e)
	assert.Equal(t, RuleDescription, e.Rule)
	got, err := Add(t.Context(), load(t, 2), org3, "192.0.2.9", "a bare address")
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.9/32", got.CIDR, "a bare address is a single-address range")
	_, err = Add(t.Context(), load(t, 2), org3, "192.0.2.9/32", "")
	e, _ = AsError(err)
	require.NotNil(t, e)
	assert.Equal(t, RuleDuplicate, e.Rule)
	assert.Empty(t, func() []string {
		var out []string
		for _, x := range mustList(t, org3) {
			if x.CIDR == "0.0.0.0/0" || x.CIDR == "::/0" {
				out = append(out, x.CIDR)
			}
		}
		return out
	}())
}

func TestOwnerReachesListPages(t *testing.T) {
	prepare(t)
	add(t, sub17, "192.0.2.0/24")
	member := memberNotOwner(t, t.Context())
	paths := []string{
		"/org/org17/settings", "/org/org17/settings/ip_allowlist", "/org/org17/settings/ip_allowlist/check",
		"/org/org17/settings/ip_allowlist/delete", "/api/v1/orgs/org17/ip_allowlist", "/api/v1/orgs/org17/ip_allowlist/check",
		"/api/v1/orgs/org17/ip_allowlist/12", "/org/org17/settings/",
	}
	for _, p := range paths {
		assert.True(t, GuardedPath(p), p)
		assert.False(t, Refused(at(outside), sub17, load(t, 2), p), "an owner of the ancestor on %s", p)
		assert.False(t, Refused(at(outside), sub17, load(t, 1), p), "a site administrator on %s", p)
		assert.True(t, Refused(at(outside), sub17, member, p), "a member on %s", p)
		assert.True(t, Refused(at(outside), sub17, nil, p), "no doer on %s", p)
	}
	for _, p := range []string{"/org/org17/settings/sso", "/org17", "/api/v1/orgs/org17", "/api/v1/orgs/org17/ip_allowlist/x", "/org/org17/settings/ip_allowlist/other"} {
		assert.False(t, GuardedPath(p), p)
		assert.True(t, Refused(at(outside), sub17, load(t, 2), p), "the owner elsewhere: %s", p)
	}
}

func TestAnonymousRefused(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	assert.True(t, Refused(at(outside), org3, nil, ""))
	assert.False(t, Refused(at(inside), org3, nil, ""))
}

func TestAdminOutsideListRefusedOnRepo(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	assert.True(t, Refused(at(outside), org3, load(t, 1), "/org3/repo3"), "site administrators are not exempt")
}

func TestJobTokenRefusedOutsideList(t *testing.T) {
	prepare(t)
	add(t, org3, listCIDR)
	// Refused never looks at Data["LoginMethod"] (action_token): a job token is decided like any request.
	assert.True(t, Refused(at(outside), org3, user_model.NewActionsUser(), ""))
}

func TestEmptyAddressRefusedWhileListInForce(t *testing.T) {
	prepare(t)
	assert.False(t, Refused(context.Background(), org3, load(t, 2), ""), "no list, no address: served")
	add(t, org3, listCIDR)
	assert.True(t, Refused(context.Background(), org3, load(t, 2), ""), "a background caller without an address")
	assert.True(t, Refused(at("garbage"), org3, load(t, 2), ""))
}

// queryCounter counts the queries of the test engine while on.
type queryCounter struct {
	on atomic.Bool
	n  atomic.Int64
}

func (q *queryCounter) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if q.on.Load() {
		q.n.Add(1)
	}
	return c.Ctx, nil
}

func (q *queryCounter) AfterProcess(*contexts.ContextHook) error { return nil }

func TestNoListNoQuery(t *testing.T) {
	prepare(t)
	q := &queryCounter{}
	unittest.GetXORMEngine().AddHook(q)
	t.Cleanup(func() { q.on.Store(false) })
	u := load(t, 2)
	assert.False(t, Refused(at(outside), org3, u, "")) // loads the count
	q.on.Store(true)
	for range 5 {
		assert.False(t, Refused(at(outside), org3, u, ""))
	}
	q.on.Store(false)
	assert.Zero(t, q.n.Load(), "no row: no query per request after the first count")
}

func TestRefusedOnColdCountErrorWithCachedEmptyRanges(t *testing.T) {
	prepare(t)
	ctx := WithAddr(t.Context(), outside)
	owners := append(pathOwners(org3), 0)
	_, err := rangesOf(ctx, owners)
	require.NoError(t, err)
	require.EqualValues(t, -1, entryCount.Load(), "the count is still cold")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	lists, err := rangesOf(cancelled, owners)
	require.NoError(t, err, "the ranges are already cached")
	for _, owner := range owners {
		require.Empty(t, lists[owner])
	}
	assert.True(t, AnyList(cancelled), "a failed count still hints that policy should be checked")
	assert.True(t, Refused(cancelled, org3, nil, ""), "a failed count refuses even with empty cached ranges")
	assert.EqualValues(t, -1, entryCount.Load(), "a failed count is not cached")
	assert.False(t, Refused(ctx, org3, nil, ""), "a healthy lookup confirms the empty lists")
}

func TestCheckIP(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	ok, err := Check(ctx, load(t, 2), org3, outside)
	require.NoError(t, err)
	assert.True(t, ok, "no list: every address is allowed")
	add(t, org3, listCIDR)
	ok, err = Check(ctx, load(t, 2), org3, inside)
	require.NoError(t, err)
	assert.True(t, ok, "#4")
	ok, err = Check(ctx, load(t, 2), org3, outside)
	require.NoError(t, err)
	assert.False(t, ok)
	_, err = Check(ctx, load(t, 2), org3, "not-an-ip")
	e, _ := AsError(err)
	require.NotNil(t, e)
	assert.Equal(t, RuleInvalid, e.Rule)
	_, err = Check(ctx, memberNotOwner(t, ctx), org3, inside)
	assert.ErrorIs(t, err, ErrPermission, "a member may not use the tool")
	_, err = Check(ctx, load(t, 2), 0, inside)
	assert.ErrorIs(t, err, ErrPermission, "the instance list needs a site administrator")
	add(t, 0, "198.51.100.0/24")
	ok, err = Check(ctx, load(t, 1), 0, outside)
	require.NoError(t, err)
	assert.True(t, ok, "the instance tool answers whether the instance list holds it")
	inForce, err := InForce(ctx, 6)
	require.NoError(t, err)
	assert.False(t, inForce, "the instance list alone puts no list in force")
}

func TestAddRemoveAudited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	e, err := Add(ctx, load(t, 2), org3, listCIDR, "office")
	require.NoError(t, err)
	_, err = Remove(ctx, load(t, 2), org3, e.ID)
	require.NoError(t, err)
	for action, side := range map[audit_model.Action]string{ActionIPAllowAdd: "after", ActionIPAllowRemove: "before"} {
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(action)).Find(&evs))
		require.Len(t, evs, 1, string(action))
		assert.EqualValues(t, org3, evs[0].ScopeID, string(action))
		assert.Contains(t, evs[0].Metadata, `"`+side+`"`, string(action))
		assert.Contains(t, evs[0].Metadata, listCIDR, string(action))
		assert.Contains(t, evs[0].Metadata, "office", string(action))
	}
	_, err = Remove(ctx, load(t, 2), org3, e.ID)
	assert.ErrorIs(t, err, ErrNotExist)
	_, err = Add(ctx, memberNotOwner(t, ctx), org3, listCIDR, "")
	assert.ErrorIs(t, err, ErrPermission)
}
