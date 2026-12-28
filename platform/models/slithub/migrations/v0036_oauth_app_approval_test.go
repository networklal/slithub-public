// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV36CreateOAuthAppApproval(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v36CreateOAuthAppApproval(t.Context(), x))
	require.NoError(t, v36CreateOAuthAppApproval(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_oauth_app_approval", "slithub_oauth_app_request"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	_, err = x.Insert(&v36OAuthAppApproval{OrgID: 3, AppID: 1, State: "approved", DecidedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v36OAuthAppApproval{OrgID: 3, AppID: 1, State: "denied", DecidedUnix: 2})
	assert.Error(t, err) // one decision per organisation and application
	_, err = x.Insert(&v36OAuthAppRequest{OrgID: 3, AppID: 1, RequesterID: 2, Reason: "ci", CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v36OAuthAppRequest{OrgID: 3, AppID: 1, RequesterID: 2, CreatedUnix: 2})
	assert.Error(t, err) // one request per member
}
