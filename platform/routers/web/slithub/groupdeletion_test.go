// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRefusePendingGroup needs the unittest database (BR-ORG-01-028 #1).
func TestRefusePendingGroup(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer grouptree.SetPending(nil)
	priv := &user_model.User{Name: "s11priv", LowerName: "s11priv", Type: user_model.UserTypeOrganization, Visibility: structs.VisibleTypePrivate}
	require.NoError(t, db.Insert(t.Context(), priv))
	for _, id := range []int64{3, priv.ID} {
		require.NoError(t, db.Insert(t.Context(), &slithub_group_model.GroupDeletion{OrgID: id, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	}
	require.NoError(t, slithub_group_model.Load(t.Context()))
	run := func(method, org string, doer int64) (int, bool) {
		ctx, resp := contexttest.MockContext(t, method+" /org/"+org+"/settings")
		contexttest.LoadUser(t, ctx, doer)
		ctx.SetPathParam("org", org)
		RefusePendingGroup(ctx)
		return resp.Code, ctx.Written()
	}
	code, written := run("POST", "org3", 2)
	assert.True(t, written)
	assert.Equal(t, http.StatusConflict, code)
	_, written = run("GET", "org3", 2)
	assert.False(t, written)
	_, written = run("POST", "s11priv", 4) // not visible: the route answers as before
	assert.False(t, written)
	_, written = run("POST", "org6", 2)
	assert.False(t, written)
}
