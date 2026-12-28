// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/private"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRecordGitPush: user_login moved to services/slithub/signin (X10b item 11, D-50).
func TestRecordGitPush(t *testing.T) {
	prepare(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})

	GitPush(t.Context(), &private.HookOptions{
		UserID: u.ID, RefFullNames: []git.RefName{"refs/heads/master"},
		OldCommitIDs: []string{"0000000000000000000000000000000000000000"}, NewCommitIDs: []string{"65f1bf27bc3bf70f64657658635e66094edbcb4d"},
	}, repo)
	es := afters(t, ActionRepoPush)
	require.Len(t, es, 1)
	assert.Equal(t, audit_model.ScopeRepository, es[0].ScopeType)
	assert.Equal(t, repo.ID, es[0].ScopeID)
	after := afterOf(t, es[0])
	assert.EqualValues(t, 1, after["ref_count"])
	assert.Equal(t, []any{"refs/heads/master"}, after["refs"])

	RecordCLI(t.Context(), []string{"gitea", "admin", "user", "list"})
	es = afters(t, ActionCLICommandRun)
	require.Len(t, es, 1)
	assert.Equal(t, audit_model.OriginCLI, es[0].Origin)
	assert.Equal(t, "admin user list", afterOf(t, es[0])["command"])
}

// TestGitPushRecordsDelegate: X15-05 (D-138, BR-GOV-02-008) the push-environment delegate of a delegated REST
// request reaches repo_push only when its member is the pusher and a grant of its organisation exists.
func TestGitPushRecordsDelegate(t *testing.T) {
	prepare(t)
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	const saID, orgID = int64(5), int64(3)
	require.NoError(t, db.Insert(t.Context(), &slithub_delegation_model.Grant{ServiceAccountID: saID, OrgID: orgID, GrantedBy: 1, CreatedUnix: 1}))
	entry := func(d auditmeta.Delegate) string {
		b, err := json.Marshal(d)
		require.NoError(t, err)
		return string(b)
	}
	good := auditmeta.Delegate{ID: saID, Name: "user5", MemberID: member.ID, MemberName: member.Name, OrgID: orgID} // X16-41: the row name of user 5
	push := func(delegate string) map[string]any {
		before := len(afters(t, ActionRepoPush))
		GitPush(reqctx.NewRequestContextForTest(t), &private.HookOptions{
			UserID: member.ID, RefFullNames: []git.RefName{"refs/heads/master"}, SlithubDelegate: delegate,
		}, repo)
		es := afters(t, ActionRepoPush)
		require.Len(t, es, before+1)
		assert.Equal(t, member.ID, es[before].ActorID)
		return audit_model.DecodeMetadata(es[before].Metadata)
	}

	md := push(entry(good))
	assert.Equal(t, map[string]any{"type": "user", "id": float64(saID), "name": "user5"}, md["on_behalf_of"])
	assert.Equal(t, auditmeta.AuthorClassDelegated, md["author_class"])
	assert.Equal(t, "user5 on behalf of @"+member.Name, md["attribution"])

	other := good
	other.MemberID = 4
	noGrant := good
	noGrant.ID = 999
	otherOrg := good
	otherOrg.OrgID = 6
	for name, v := range map[string]string{
		"member is not the pusher": entry(other), "no grant": entry(noGrant), "grant of another organisation": entry(otherOrg),
		"malformed": "{not json", "none": "",
	} {
		md := push(v)
		assert.Nil(t, md["on_behalf_of"], name)
		assert.Nil(t, md["author_class"], name)
		assert.Nil(t, md["attribution"], name)
	}
}

// TestGitPushDelegateNamesFromUserRows (X16-41): the names of an entry are ignored; the attribution names the rows.
func TestGitPushDelegateNamesFromUserRows(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, db.Insert(t.Context(), &slithub_delegation_model.Grant{ServiceAccountID: 5, OrgID: 3, GrantedBy: 1, CreatedUnix: 1}))
	b, err := json.Marshal(auditmeta.Delegate{ID: 5, Name: "x", MemberID: 4, MemberName: "y", OrgID: 3})
	require.NoError(t, err)
	before := len(afters(t, ActionRepoPush))
	GitPush(reqctx.NewRequestContextForTest(t), &private.HookOptions{
		UserID: 4, RefFullNames: []git.RefName{"refs/heads/master"}, SlithubDelegate: string(b),
	}, repo)
	es := afters(t, ActionRepoPush)
	require.Len(t, es, before+1)
	md := audit_model.DecodeMetadata(es[before].Metadata)
	obo, _ := md["on_behalf_of"].(map[string]any)
	require.NotNil(t, obo)
	assert.Equal(t, "user5", obo["name"])
	assert.Equal(t, "user5 on behalf of @user4", md["attribution"])
}
