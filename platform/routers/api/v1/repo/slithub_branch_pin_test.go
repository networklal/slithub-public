// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-05-007

import (
	"fmt"
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	checksource_model "gitea.dev/models/slithub/checksource"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	slithub_checksource "gitea.dev/services/slithub/checksource"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEditBranchProtectionSourceEventKeepsOldPins: a PATCH that replaces the contexts and the pins records a
// status_check_source_set event whose before map is the pin the rule held, not an already pruned one (M7).
func TestEditBranchProtectionSourceEventKeepsOldPins(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	const userA, userB = int64(2), int64(4)
	pb := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "nobranch", EnableStatusCheck: true, StatusCheckContexts: []string{"ci/a"}}
	require.NoError(t, db.Insert(t.Context(), pb))
	require.NoError(t, checksource_model.Replace(t.Context(), repo.ID, pb.ID, map[string]int64{"ci/a": userA}))

	ctx, resp := contexttest.MockAPIContext(t, "repos/user2/repo1/branch_protections/nobranch")
	contexttest.LoadUser(t, ctx, userA)
	contexttest.LoadRepo(t, ctx, repo.ID)
	ctx.SetPathParam("*", "nobranch")
	web.SetForm(ctx, &api.EditBranchProtectionOption{
		StatusCheckContexts: []string{"ci/b"},
		StatusCheckSources:  map[string]string{"ci/b": "user4"},
	})
	EditBranchProtection(ctx)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(slithub_checksource.ActionStatusCheckSourceSet)).OrderBy("id").Find(&events))
	require.Len(t, events, 1)
	md := audit_model.DecodeMetadata(events[0].Metadata)
	assert.Equal(t, fmt.Sprint(map[string]any{"ci/a": float64(userA)}), fmt.Sprint(md["before"]), "the old pin is in the before map")
	assert.Equal(t, fmt.Sprint(map[string]any{"ci/b": float64(userB)}), fmt.Sprint(md["after"]))
	rows, err := checksource_model.ListByRule(t.Context(), pb.ID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "ci/b", rows[0].Context)
}
