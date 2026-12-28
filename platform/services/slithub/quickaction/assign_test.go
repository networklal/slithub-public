// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package quickaction

import (
	"fmt"
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestParseAssign(t *testing.T) {
	assert.Equal(t, []string{"a", "b", "c"}, ParseAssign("text\r\n  /assign @a @b @A\r\n/assign @c and @d\r\n"))
	for _, s := range []string{
		"please /assign @a", "> /assign @a", "```\n/assign @a\n```", "~~~~\r\n~~~\r\n/assign @a\r\n~~~~",
		"```go\n```x\n/assign @a", "/assign a", "/assign", "/assignee @a",
	} {
		assert.Empty(t, ParseAssign(s), s)
	}
	assert.Equal(t, []string{"z"}, ParseAssign("```\nx\n```\n/assign @z"))
	assert.Equal(t, []string{"z"}, ParseAssign("```code``` text\n/assign @z"))

	var names, lines []string
	for i := range 25 {
		names = append(names, fmt.Sprintf("@u%d", i))
		lines = append(lines, fmt.Sprintf("/assign @l%d", i))
	}
	assert.Len(t, ParseAssign("/assign "+strings.Join(names, " ")), maxAssignNames)
	assert.Len(t, ParseAssign(strings.Join(lines, "\n")), maxCommandLines)
}

// fixtures: repo 1 belongs to user 2, issue 2 is its change request, issue 1 an issue; user 4 has read access only
// by the repository being public; user 5 has no access once it is private; user 3 is an organisation.
func TestAssignees(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pull := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	names := []string{"user3", "nosuchuser", "user5", owner.Name}

	repo.IsPrivate = true // on a public repository every user can read change requests and so is assignable
	ids, err := Assignees(t.Context(), repo, pull, owner, names)
	require.NoError(t, err)
	assert.Equal(t, []int64{owner.ID}, ids, "organisation, unknown and no-access names are skipped")

	repo.IsPrivate = false
	// a reader, also as the author of the change request (BR-CR-01-011 Rule 3)
	pull.PosterID = reader.ID
	ids, err = Assignees(t.Context(), repo, pull, reader, names)
	require.NoError(t, err)
	assert.Empty(t, ids)

	ids, err = Assignees(t.Context(), repo, issue, owner, names)
	require.NoError(t, err)
	assert.Empty(t, ids)

	collaborator := []string{reader.Name}
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repo.ID, UserID: reader.ID, Mode: 2}))
	ids, err = Assignees(t.Context(), repo, pull, owner, collaborator)
	require.NoError(t, err)
	assert.Equal(t, []int64{reader.ID}, ids, "control")
	require.NoError(t, db.Insert(t.Context(), &user_model.Blocking{BlockerID: reader.ID, BlockeeID: owner.ID}))
	ids, err = Assignees(t.Context(), repo, pull, owner, collaborator)
	require.NoError(t, err)
	assert.Empty(t, ids, "a user who blocked the doer is skipped")
}

func TestWithAssignees(t *testing.T) {
	a, b := &user_model.User{ID: 1}, &user_model.User{ID: 2}
	assert.Equal(t, []*user_model.User{a, b}, WithAssignees([]*user_model.User{a}, []*user_model.User{a, b}))
	assert.Equal(t, []*user_model.User{a}, WithAssignees([]*user_model.User{a}, nil))
}
