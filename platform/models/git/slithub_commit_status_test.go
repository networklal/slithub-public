// slithub: BR-CR-06-002
// SPDX-License-Identifier: MIT

package git_test

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/commitstatus"

	"github.com/stretchr/testify/assert"
)

// every state of the check model filters, not only the five of upstream (BR-CR-06-002)
func TestCommitStatusOptionsNewStates(t *testing.T) {
	assert.NoError(t, unittest.PrepareTestDatabase())
	sha := "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"
	for i, st := range []string{"neutral", "success"} {
		assert.NoError(t, db.Insert(t.Context(), &git_model.CommitStatus{
			RepoID: 1, SHA: sha, Index: int64(i + 1), Context: "ctx" + st, ContextHash: git_model.HashCommitStatusContext("ctx" + st), State: commitstatus.CommitStatusState(st),
		}))
	}
	rows, total, err := db.FindAndCount[git_model.CommitStatus](t.Context(), &git_model.CommitStatusOptions{
		ListOptions: db.ListOptions{Page: 1, PageSize: 50}, RepoID: 1, SHA: sha, State: "neutral",
	})
	assert.NoError(t, err)
	assert.EqualValues(t, 1, total)
	if assert.Len(t, rows, 1) {
		assert.EqualValues(t, "neutral", rows[0].State)
	}
}
