// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"errors" // slithub: BR-REPO-06-009
	"testing"

	asymkey_model "gitea.dev/models/asymkey" // slithub: BR-REPO-06-021
	"gitea.dev/models/db"                    // slithub: BR-REPO-06-021
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user" // slithub: BR-REPO-06-021
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyCommits(t *testing.T) {
	unittest.PrepareTestEnv(t)
	// a registered key stores the e-mails it vouches for; the fixture row holds none // slithub: BR-REPO-06-021
	n, err := db.GetEngine(t.Context()).ID(5).Cols("emails").Update(&asymkey_model.GPGKey{Emails: []*user_model.EmailAddress{{UID: 36, Email: "abcde@gitea.com"}}}) // slithub: BR-REPO-06-021
	require.NoError(t, err)                                                                                                                                         // slithub: BR-REPO-06-021
	require.EqualValues(t, 1, n)                                                                                                                                    // slithub: BR-REPO-06-021

	gitRepo, err := git.OpenRepositoryLocal(t.Context(), "tests/repos/repo1_hook_verification")
	require.NoError(t, err)
	defer gitRepo.Close()

	objectFormat, err := gitRepo.GetObjectFormat(t.Context())
	assert.NoError(t, err)

	testCases := []struct {
		base, head string
		verified   bool
	}{
		{"72920278f2f999e3005801e5d5b8ab8139d3641c", "d766f2917716d45be24bfa968b8409544941be32", true},
		{objectFormat.EmptyObjectID().String(), "93eac826f6188f34646cea81bf426aa5ba7d3bfe", true}, // New branch with verified commit
		{"9779d17a04f1e2640583d35703c62460b2d86e0a", "72920278f2f999e3005801e5d5b8ab8139d3641c", false},
		{objectFormat.EmptyObjectID().String(), "9ce3f779ae33f31fce17fac3c512047b75d7498b", false}, // New branch with unverified commit
	}

	for _, tc := range testCases {
		err = verifyCommits(t.Context(), tc.base, tc.head, gitRepo, nil)
		if tc.verified {
			assert.NoError(t, err)
		} else {
			assert.Error(t, err)
			// slithub: BR-REPO-06-009 the error is joined by gitcmd, so a plain type assertion fails
			assert.True(t, isErrUnverifiedCommit(err))                 // slithub: BR-REPO-06-009
			unverified, ok := errors.AsType[*errUnverifiedCommit](err) // slithub: BR-REPO-06-009
			require.True(t, ok)                                        // slithub: BR-REPO-06-009
			assert.Len(t, unverified.sha, len(tc.head))                // slithub: BR-REPO-06-009
		}
	}
}
