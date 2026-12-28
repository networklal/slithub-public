// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"net/http"
	"testing"

	"gitea.dev/models/perm"

	"github.com/stretchr/testify/assert"
)

func TestDoerCheckCoversWiki(t *testing.T) {
	const (
		none      = perm.AccessModeNone
		read      = perm.AccessModeRead
		write     = perm.AccessModeWrite
		admin     = perm.AccessModeAdmin
		rule      = "scopes: rule no_grant_above_doer: "
		codeWrite = rule + "write_repository needs write access to the code of the repository"
		codeRead  = rule + "read_repository needs read access to the code of the repository"
		wikiWrite = rule + "write_repository needs write access to the wiki of the repository"
		wikiRead  = rule + "read_repository needs read access to the wiki of the repository"
	)
	cases := []struct {
		name        string
		requested   perm.AccessMode
		code        perm.AccessMode
		wiki        perm.AccessMode
		wikiEnabled bool
		wantRefusal string
	}{
		{name: "enabled wiki must allow write", requested: write, code: write, wiki: read, wikiEnabled: true, wantRefusal: wikiWrite},
		{name: "enabled wiki must allow read", requested: read, code: write, wiki: none, wikiEnabled: true, wantRefusal: wikiRead},
		{name: "code write refusal takes precedence", requested: write, code: read, wiki: none, wikiEnabled: true, wantRefusal: codeWrite},
		{name: "code read refusal takes precedence", requested: read, code: none, wiki: none, wikiEnabled: true, wantRefusal: codeRead},
		{name: "read allowed on both enabled units", requested: read, code: write, wiki: read, wikiEnabled: true},
		{name: "write allowed on both enabled units", requested: write, code: write, wiki: write, wikiEnabled: true},
		{name: "admin access satisfies write", requested: write, code: admin, wiki: admin, wikiEnabled: true},
		{name: "disabled wiki does not constrain code write", requested: write, code: write, wiki: none},
		{name: "disabled wiki does not bypass code refusal", requested: write, code: read, wiki: none, wantRefusal: codeWrite},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const existingRevision = 1
			revision, calls := existingRevision, 0
			fakeIssuer := func() {
				calls++
				revision++
			}

			err := checkRepoUnits(tc.requested, tc.code, tc.wiki, tc.wikiEnabled)
			if err == nil {
				fakeIssuer()
			}

			if tc.wantRefusal == "" {
				assert.True(t, err == nil, "policy should allow the operation")
				assert.Equal(t, 1, calls)
				assert.Equal(t, existingRevision+1, revision)
				return
			}
			refusal, ok := AsError(err)
			if assert.True(t, ok && refusal != nil, "policy should return a typed refusal") {
				assert.Equal(t, http.StatusForbidden, refusal.Status)
				assert.Equal(t, tc.wantRefusal, refusal.Msg)
			}
			assert.Zero(t, calls)
			assert.Equal(t, existingRevision, revision)
		})
	}
}
