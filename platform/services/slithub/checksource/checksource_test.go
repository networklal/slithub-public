// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checksource

import (
	"fmt"
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	checksource_model "gitea.dev/models/slithub/checksource"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sha1       = "1111111111111111111111111111111111111111"
	repoID     = int64(1) // owned by user2
	userA      = int64(2)
	userB      = int64(4)
	orgUserID  = int64(3)
	ctxBuild   = "ci/build"
	ctxPattern = "ci/*"
)

func prepare(t *testing.T) *git_model.ProtectedBranch {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(git_model.CommitStatus), new(checksource_model.Source)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	pb := &git_model.ProtectedBranch{RepoID: repoID, RuleName: "main", EnableStatusCheck: true, StatusCheckContexts: []string{ctxBuild}}
	require.NoError(t, db.Insert(t.Context(), pb))
	return pb
}

var nextIndex int64

// post inserts a status row; hash is the context hash ("" hashes the context alone, as a user's status does).
func post(t *testing.T, creator int64, context, hash string, state commitstatus.CommitStatusState) {
	if hash == "" {
		hash = git_model.HashCommitStatusContext(context)
	}
	nextIndex++
	require.NoError(t, db.Insert(t.Context(), &git_model.CommitStatus{RepoID: repoID, SHA: sha1, Index: nextIndex, State: state, Context: context, ContextHash: hash, CreatorID: creator}))
}

// state is what the merge gate sees: the newest status per hash, filtered, then merged for the required patterns.
func gate(t *testing.T, pb *git_model.ProtectedBranch) (commitstatus.CommitStatusState, []*git_model.CommitStatus) {
	latest, err := git_model.GetLatestCommitStatus(t.Context(), repoID, sha1, db.ListOptionsAll)
	require.NoError(t, err)
	out, err := Filter(t.Context(), repoID, sha1, pb, latest)
	require.NoError(t, err)
	required := len(out) > 0
	if !required {
		return commitstatus.CommitStatusPending, out
	}
	found := false
	var matched []*git_model.CommitStatus
	for _, s := range out {
		for _, c := range pb.StatusCheckContexts {
			if c == s.Context || (c == ctxPattern && len(s.Context) > 3 && s.Context[:3] == "ci/") {
				matched = append(matched, s)
				found = true
			}
		}
	}
	if !found {
		return commitstatus.CommitStatusPending, out
	}
	return git_model.CalcCommitStatus(matched).State, out
}

func pin(t *testing.T, pb *git_model.ProtectedBranch, ctxName string, source int64) {
	require.NoError(t, checksource_model.Replace(t.Context(), pb.RepoID, pb.ID, map[string]int64{ctxName: source}))
}

func TestFilter(t *testing.T) {
	t.Run("no pin returns the input unchanged", func(t *testing.T) {
		pb := prepare(t)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		latest, err := git_model.GetLatestCommitStatus(t.Context(), repoID, sha1, db.ListOptionsAll)
		require.NoError(t, err)
		out, err := Filter(t.Context(), repoID, sha1, pb, latest)
		require.NoError(t, err)
		assert.Equal(t, latest, out)
		out, err = Filter(t.Context(), repoID, sha1, nil, latest)
		require.NoError(t, err)
		assert.Equal(t, latest, out)
	})
	t.Run("another source is ignored, the pinned one counts", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, userA)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ := gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusPending, st, "an impostor's success does not satisfy")
		post(t, userA, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ = gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusSuccess, st)
	})
	t.Run("order: the pinned source's own newest decides either way", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, userA)
		post(t, userA, ctxBuild, "", commitstatus.CommitStatusSuccess)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusFailure)
		st, _ := gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusSuccess, st, "a later failure of another source is ignored")

		pb = prepare(t)
		pin(t, pb, ctxBuild, userA)
		post(t, userA, ctxBuild, "", commitstatus.CommitStatusFailure)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ = gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusFailure, st, "a later success of another source does not mask the failure")
	})
	t.Run("glob patterns and unpinned contexts", func(t *testing.T) {
		pb := prepare(t)
		pb.StatusCheckContexts = []string{ctxPattern, "lint"}
		pin(t, pb, ctxPattern, userA)
		post(t, userB, "ci/x", "", commitstatus.CommitStatusSuccess)
		post(t, userA, "ci/y", "", commitstatus.CommitStatusSuccess)
		post(t, userB, "lint", "", commitstatus.CommitStatusSuccess)
		_, out := gate(t, pb)
		got := map[string]int64{}
		for _, s := range out {
			got[s.Context] = s.CreatorID
		}
		assert.Equal(t, map[string]int64{"ci/y": userA, "lint": userB}, got)
	})
	t.Run("gitea-actions pin", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, user_model.ActionsUserID)
		pipeline := git_model.HashCommitStatusContext(ctxBuild + "|workflow 1")
		post(t, user_model.ActionsUserID, ctxBuild, pipeline, commitstatus.CommitStatusPending)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ := gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusPending, st, "a user's success with the pipeline pending stays pending")
		post(t, user_model.ActionsUserID, ctxBuild, pipeline, commitstatus.CommitStatusSuccess)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusFailure)
		st, _ = gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusSuccess, st, "a user's failure beside the pipeline's success is ignored")
	})
	t.Run("two workflows, one context", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, user_model.ActionsUserID)
		h1, h2 := git_model.HashCommitStatusContext(ctxBuild+"|w1"), git_model.HashCommitStatusContext(ctxBuild+"|w2")
		post(t, user_model.ActionsUserID, ctxBuild, h1, commitstatus.CommitStatusFailure)
		post(t, user_model.ActionsUserID, ctxBuild, h2, commitstatus.CommitStatusSuccess)
		st, _ := gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusFailure, st, "the failure of one workflow stays")
	})
	t.Run("a scoped overlap does not let another source's success satisfy the pin", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, userA)
		defer func() {
			_, _ = db.GetEngine(t.Context()).Where("1=1").Delete(new(actions_model.ActionScopedWorkflowSource))
		}()
		require.NoError(t, db.Insert(t.Context(), &actions_model.ActionScopedWorkflowSource{
			OwnerID: 2, SourceRepoID: 1,
			WorkflowConfigs: map[string]*actions_model.ScopedWorkflowConfig{"ci.yaml": {Required: true, Patterns: []string{ctxBuild}}},
		}))
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ := gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusPending, st, "an impostor's success is dropped though the context is also scoped")
		post(t, userA, ctxBuild, "", commitstatus.CommitStatusSuccess)
		st, _ = gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusSuccess, st)
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusFailure)
		st, _ = gate(t, pb)
		assert.Equal(t, commitstatus.CommitStatusFailure, st, "another source's failure in a scoped context still counts")
	})
	t.Run("a pin cannot weaken a rule that does not check statuses", func(t *testing.T) {
		pb := prepare(t)
		pin(t, pb, ctxBuild, userA)
		pb.EnableStatusCheck = false
		post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
		latest, err := git_model.GetLatestCommitStatus(t.Context(), repoID, sha1, db.ListOptionsAll)
		require.NoError(t, err)
		out, err := Filter(t.Context(), repoID, sha1, pb, latest)
		require.NoError(t, err)
		assert.Equal(t, latest, out)
	})
}

func TestFilterUnknownSourceFailsClosed(t *testing.T) {
	for name, source := range map[string]int64{"erased": 0, "ghost": -1, "deleted user": 99999} {
		t.Run(name, func(t *testing.T) {
			pb := prepare(t)
			pin(t, pb, ctxBuild, source)
			post(t, source, ctxBuild, "", commitstatus.CommitStatusSuccess)
			post(t, userB, ctxBuild, "", commitstatus.CommitStatusSuccess)
			st, out := gate(t, pb)
			assert.Equal(t, commitstatus.CommitStatusPending, st)
			assert.Empty(t, out, "every status of the pinned context is dropped")
		})
	}
}

func TestValidate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	contexts := []string{ctxBuild}
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userA})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: orgUserID})
	require.True(t, org.IsOrganization())

	ids, err := Validate(ctx, contexts, map[string]string{ctxBuild: user2.Name})
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{ctxBuild: userA}, ids)
	ids, err = Validate(ctx, contexts, map[string]string{ctxBuild: ActionsLogin})
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{ctxBuild: user_model.ActionsUserID}, ids)

	for _, c := range []struct {
		sources map[string]string
		reason  string
	}{
		{map[string]string{"ci/none": user2.Name}, "context ci/none is not a required check"},
		{map[string]string{ctxBuild: "nobody-here"}, "unknown account nobody-here"},
		{map[string]string{ctxBuild: org.Name}, "account " + org.Name + " is an organisation"},
	} {
		_, err := Validate(ctx, contexts, c.sources)
		var invalid *InvalidError
		require.ErrorAs(t, err, &invalid)
		assert.Equal(t, "status_check_source: "+c.reason, err.Error())
	}
}

func TestSetSourceAcceptsBot(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	bot := &user_model.User{Name: "pinbot", LowerName: "pinbot", Email: "pinbot@example.com", Type: user_model.UserTypeBot, IsActive: true}
	require.NoError(t, db.Insert(t.Context(), bot))
	ids, err := Validate(t.Context(), []string{ctxBuild}, map[string]string{ctxBuild: "pinbot"})
	require.NoError(t, err)
	assert.Equal(t, bot.ID, ids[ctxBuild])
	assert.True(t, validSource(t.Context(), bot.ID))
}

func TestRetain(t *testing.T) {
	pb := prepare(t)
	require.NoError(t, checksource_model.Replace(t.Context(), pb.RepoID, pb.ID, map[string]int64{ctxBuild: userA, "ci/other": userB}))
	require.NoError(t, Retain(t.Context(), pb))
	m, err := Map(t.Context(), pb.ID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{ctxBuild: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userA}).Name}, m)
	pb.StatusCheckContexts = nil
	require.NoError(t, Retain(t.Context(), pb))
	m, err = Map(t.Context(), pb.ID)
	require.NoError(t, err)
	assert.Empty(t, m)
}

func TestPruneOnRuleDelete(t *testing.T) {
	pb := prepare(t)
	pin(t, pb, ctxBuild, user_model.ActionsUserID)
	m, err := Map(t.Context(), pb.ID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{ctxBuild: ActionsLogin}, m)
	require.NoError(t, Prune(t.Context(), pb.ID))
	m, err = Map(t.Context(), pb.ID)
	require.NoError(t, err)
	assert.Empty(t, m)
}

func TestSetAudits(t *testing.T) {
	pb := prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	pb.Repo = repo
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userA})
	count := func() int64 {
		n, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionStatusCheckSourceSet)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}

	require.NoError(t, Set(t.Context(), doer, pb, map[string]int64{ctxBuild: userB}))
	assert.EqualValues(t, 1, count())
	require.NoError(t, Set(t.Context(), doer, pb, map[string]int64{ctxBuild: user_model.ActionsUserID}))
	assert.EqualValues(t, 2, count())
	require.NoError(t, Retain(t.Context(), pb))
	require.NoError(t, Prune(t.Context(), pb.ID))
	assert.EqualValues(t, 2, count(), "Retain and Prune write no event")

	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionStatusCheckSourceSet)).OrderBy("id").Find(&events))
	require.Len(t, events, 2)
	md := audit_model.DecodeMetadata(events[1].Metadata)
	assert.Equal(t, "main", md["rule"])
	assert.Equal(t, fmt.Sprint(map[string]any{ctxBuild: float64(userB)}), fmt.Sprint(md["before"]), "IDs only, no login")
	assert.Equal(t, fmt.Sprint(map[string]any{ctxBuild: float64(user_model.ActionsUserID)}), fmt.Sprint(md["after"]))
	assert.NotContains(t, events[1].Metadata, doer.Name)
	assert.Contains(t, events[1].Message, "main")

	v := &structs.AuditEventV1{Action: string(ActionStatusCheckSourceSet), Before: md["before"], After: md["after"]}
	RenderEvent(t.Context(), v)
	assert.Equal(t, map[string]string{ctxBuild: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userB}).Name}, v.Before)
	assert.Equal(t, map[string]string{ctxBuild: ActionsLogin}, v.After)
	v = &structs.AuditEventV1{Action: string(ActionStatusCheckSourceSet), After: map[string]any{ctxBuild: float64(0)}}
	RenderEvent(t.Context(), v)
	assert.Equal(t, map[string]string{ctxBuild: user_model.GhostUserName}, v.After, "an erased account shows as Ghost")
}
