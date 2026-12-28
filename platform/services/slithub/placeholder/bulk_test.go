// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder // slithub: BR-MIG-04-008

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func capRows(n int64) func() {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "placeholder.bulk_max_rows", Value: n}})
	return func() { registry.Replace(nil) }
}

func TestParseBulkCSV(t *testing.T) {
	rows, err := ParseBulkCSV(strings.NewReader("\ufefftarget_user,x,placeholder_id\n\"a,b\",y,7\n,z,8\n"))
	require.NoError(t, err)
	assert.Equal(t, []BulkRow{{1, "7", "a,b"}, {2, "8", ""}}, rows)
	_, err = ParseBulkCSV(strings.NewReader("placeholder_id\n1\n"))
	assert.EqualError(t, err, "CSV header must contain placeholder_id and target_user")
	defer capRows(1)()
	_, err = ParseBulkCSV(strings.NewReader("placeholder_id,target_user\n1,a\n2,b\n"))
	assert.EqualError(t, err, "CSV has more than 1 rows (rule placeholder.bulk_max_rows)")
}

func TestCSVCell(t *testing.T) {
	for _, first := range []string{"=", "+", "-", "@", "\t", "\r"} {
		assert.Equal(t, "'"+first+"x", csvCell(first+"x"))
	}
	assert.Equal(t, "x=", csvCell("x="))
	assert.Empty(t, csvCell(""))
}

func TestBulkCounts(t *testing.T) {
	e := setup(t)
	_, one := e.placeholder(t, 1, "one")
	_, two := e.placeholder(t, 2, "two")
	_, three := e.placeholder(t, 3, "three")
	defer test.MockVariableValue(&request, func(ctx context.Context, doer *user_model.User, org *organization.Organization, ref, login string) (*RequestView, error) {
		if login == "nobody" {
			return nil, refuseTarget(login, "no such user")
		}
		return Request(ctx, doer, org, ref, login)
	})()
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	res, err := Bulk(e.ctx, e.owner, e.org, []BulkRow{{1, id(one.ID), e.two.Name}, {2, id(two.ID), "nobody"}, {3, id(three.ID), ""}})
	require.NoError(t, err)
	assert.Equal(t, [3]int{1, 1, 1}, [3]int{res.Processed, res.Failed, res.Skipped})
	assert.Equal(t, "target nobody cannot take a placeholder: no such user (rule placeholder_target)", res.Rows[1].Reason)
	assert.Equal(t, "two", res.Rows[1].SourceUsername)
	res, err = Bulk(e.ctx, e.owner, e.org, []BulkRow{{1, id(one.ID), e.two.Name}}) // already pending
	require.NoError(t, err)
	assert.Equal(t, 1, res.Skipped)

	_, err = db.GetEngine(e.ctx).Where("placeholder_id = ?", one.ID).Cols("state").
		Update(&slithub_placeholder_model.Reassignment{State: slithub_placeholder_model.StateCompleted})
	require.NoError(t, err)
	res, err = Bulk(e.ctx, e.owner, e.org, []BulkRow{{1, id(one.ID), e.two.Name}}) // already completed
	require.NoError(t, err)
	assert.Equal(t, 1, res.Skipped)
}

func TestBulkReassignTooMany(t *testing.T) {
	e := setup(t)
	calls := 0
	defer test.MockVariableValue(&request, func(context.Context, *user_model.User, *organization.Organization, string, string) (*RequestView, error) {
		calls++
		return &RequestView{}, nil
	})()
	defer capRows(2)()
	_, err := Bulk(e.ctx, e.owner, e.org, make([]BulkRow, 3))
	assert.EqualError(t, err, "too many reassignments: at most 2 (rule placeholder.bulk_max_rows)")
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Zero(t, calls)
	_, err = Bulk(e.ctx, e.owner, e.org, make([]BulkRow, 2))
	assert.NoError(t, err)
}

func TestResolveTarget(t *testing.T) {
	e := setup(t)
	u := e.two
	assert.Equal(t, "someone", ResolveTarget(e.ctx, e.owner, "someone"))
	set := func(hidden bool, visibility int) {
		_, err := db.GetEngine(e.ctx).ID(u.ID).Cols("keep_email_private", "visibility").Update(&user_model.User{KeepEmailPrivate: hidden, Visibility: structs.VisibleType(visibility)})
		require.NoError(t, err)
	}
	set(false, 0)
	assert.Equal(t, u.Name, ResolveTarget(e.ctx, e.owner, u.Email))
	set(true, 0)
	assert.Equal(t, u.Email, ResolveTarget(e.ctx, e.owner, u.Email))
	set(false, 2)
	assert.Equal(t, u.Email, ResolveTarget(e.ctx, e.owner, u.Email), "a private account")
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	assert.Equal(t, u.Name, ResolveTarget(e.ctx, admin, u.Email))
}
