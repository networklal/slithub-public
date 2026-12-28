// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package serviceaccount

import (
	"errors"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMayJoin(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	// org 3 has the subgroup 6
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3, Segment: "sub", Depth: 2}}, map[int64]string{3: "org3"}, nil)

	require.NoError(t, Insert(ctx, &ServiceAccount{UserID: 2, Level: LevelInstance, CreatedBy: 1, CreatedUnix: 1}))
	require.NoError(t, Insert(ctx, &ServiceAccount{UserID: 4, Level: LevelOrg, OrgID: 3, CreatedBy: 1, CreatedUnix: 1}))
	require.NoError(t, Insert(ctx, &ServiceAccount{UserID: 5, Level: LevelRepo, RepoID: 10, CreatedBy: 1, CreatedUnix: 1}))

	denied := func(err error) bool { return errors.Is(err, util.ErrPermissionDenied) }
	assert.NoError(t, MayJoin(ctx, 8, 7, 0), "non-account")
	assert.NoError(t, MayJoin(ctx, 2, 7, 11), "instance")
	assert.NoError(t, MayJoin(ctx, 4, 3, 0), "own organisation")
	assert.NoError(t, MayJoin(ctx, 4, 6, 12), "subgroup")
	assert.True(t, denied(MayJoin(ctx, 4, 7, 0)), "other organisation")
	assert.NoError(t, MayJoin(ctx, 5, 9, 10), "own repository")
	assert.True(t, denied(MayJoin(ctx, 5, 9, 11)), "other repository")
	assert.True(t, denied(MayJoin(ctx, 5, 9, 0)), "team")

	_, err := DeleteRow(ctx, 4)
	require.NoError(t, err)
	row, err := Get(ctx, 4)
	require.NoError(t, err)
	assert.Nil(t, row)
}
