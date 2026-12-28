// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private // slithub: BR-COLLAB-05-012

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/private"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wikiPushCtx builds the context of user2 pushing to user2/repo2 (code or wiki). // slithub: BR-COLLAB-05-012
func wikiPushCtx(t *testing.T, isWiki bool) (*preReceiveContext, func()) { // slithub: BR-COLLAB-05-012
	ctx, _, closeRepo := wikiPushCtxFor(t, isWiki, "user2", "repo2", 2) // slithub: BR-COLLAB-05-012
	return ctx, closeRepo                                               // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012

// wikiPushCtxFor builds the context of user uid pushing to owner/repo and returns the response recorder. // slithub: BR-COLLAB-05-012
func wikiPushCtxFor(t *testing.T, isWiki bool, owner, repo string, uid int64) (*preReceiveContext, *httptest.ResponseRecorder, func()) { // slithub: BR-COLLAB-05-012
	mockCtx, resp := contexttest.MockPrivateContext(t, "/")                                                     // slithub: BR-COLLAB-05-012
	ctx := &preReceiveContext{PrivateContext: mockCtx, opts: &private.HookOptions{UserID: uid, IsWiki: isWiki}} // slithub: BR-COLLAB-05-012
	ctx.SetPathParam("owner", owner)                                                                            // slithub: BR-COLLAB-05-012
	ctx.SetPathParam("repo", repo)                                                                              // slithub: BR-COLLAB-05-012
	RepoAssignment(ctx.PrivateContext)                                                                          // slithub: BR-COLLAB-05-012
	require.False(t, ctx.Written())                                                                             // slithub: BR-COLLAB-05-012
	loadContextDoerPermission(ctx.PrivateContext, uid, "")                                                      // slithub: BR-COLLAB-05-012
	return ctx, resp, func() { ctx.Repo.GitRepo.Close() }                                                       // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012

// A protected branch rule of the code repository must not match a wiki branch of the same name (012-C22). // slithub: BR-COLLAB-05-012
func TestPreReceiveWikiIgnoresCodeBranchProtection(t *testing.T) { // slithub: BR-COLLAB-05-012
	require.NoError(t, unittest.PrepareTestDatabase())                                             // slithub: BR-COLLAB-05-012
	a, b := "205ac761f3326a7ebe416e8673760016450b5cec", "1032bbf17fbc0d9c95bb5418dabe8f8c99278700" // slithub: BR-COLLAB-05-012
	for _, isWiki := range []bool{false, true} {                                                   // slithub: BR-COLLAB-05-012
		ctx, closeRepo := wikiPushCtx(t, isWiki)                                                                                       // slithub: BR-COLLAB-05-012
		t.Cleanup(closeRepo)                                                                                                           // slithub: BR-COLLAB-05-012
		rule := git_model.ProtectedBranch{RepoID: ctx.Repo.Repository.ID, RuleName: "wikiprobe", CanPush: true, EnableWhitelist: true} // slithub: BR-COLLAB-05-012
		require.NoError(t, db.Insert(t.Context(), &rule))                                                                              // slithub: BR-COLLAB-05-012
		preReceiveBranch(ctx, a, b, git.RefNameFromBranch("wikiprobe"))                                                                // slithub: BR-COLLAB-05-012
		assert.Equal(t, !isWiki, ctx.Written(), "isWiki=%v", isWiki)                                                                   // slithub: BR-COLLAB-05-012
		require.NoError(t, git_model.DeleteProtectedBranch(t.Context(), ctx.Repo.Repository, rule.ID))                                 // slithub: BR-COLLAB-05-012
	} // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012

// A protected tag pattern of the code repository must not match a wiki tag. // slithub: BR-COLLAB-05-012
func TestPreReceiveWikiIgnoresCodeTagProtection(t *testing.T) { // slithub: BR-COLLAB-05-012
	require.NoError(t, unittest.PrepareTestDatabase())                                             // slithub: BR-COLLAB-05-012
	a, b := "205ac761f3326a7ebe416e8673760016450b5cec", "1032bbf17fbc0d9c95bb5418dabe8f8c99278700" // slithub: BR-COLLAB-05-012
	for _, isWiki := range []bool{false, true} {                                                   // slithub: BR-COLLAB-05-012
		ctx, closeRepo := wikiPushCtx(t, isWiki)                                                                                // slithub: BR-COLLAB-05-012
		t.Cleanup(closeRepo)                                                                                                    // slithub: BR-COLLAB-05-012
		tag := git_model.ProtectedTag{RepoID: ctx.Repo.Repository.ID, NamePattern: "wikitag", AllowlistUserIDs: []int64{99999}} // slithub: BR-COLLAB-05-012
		require.NoError(t, db.Insert(t.Context(), &tag))                                                                        // slithub: BR-COLLAB-05-012
		preReceiveTag(ctx, a, b, git.RefNameFromTag("wikitag"))                                                                 // slithub: BR-COLLAB-05-012
		assert.Equal(t, !isWiki, ctx.Written(), "isWiki=%v", isWiki)                                                            // slithub: BR-COLLAB-05-012
		_, err := db.GetEngine(t.Context()).ID(tag.ID).Delete(&git_model.ProtectedTag{})                                        // slithub: BR-COLLAB-05-012
		require.NoError(t, err)                                                                                                 // slithub: BR-COLLAB-05-012
	} // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012

// A wiki push needs wiki write: code write alone must not pass the hook check, also through the maintainer path (M1). // slithub: BR-COLLAB-05-012
// user4 is in team2 of org3, which has write on every unit of org3/repo3; the case sets the team's code and wiki modes (read on the other unit). // slithub: BR-COLLAB-05-012
func TestPreReceiveWikiNeedsWikiWrite(t *testing.T) { // slithub: BR-COLLAB-05-012
	require.NoError(t, unittest.PrepareTestDatabase()) // slithub: BR-COLLAB-05-012
	master := git.RefNameFromBranch("master")          // slithub: BR-COLLAB-05-012
	for _, c := range []struct {                       // slithub: BR-COLLAB-05-012
		name       string          // slithub: BR-COLLAB-05-012
		code, wiki perm.AccessMode // slithub: BR-COLLAB-05-012
		isWiki     bool            // slithub: BR-COLLAB-05-012
		want       bool            // slithub: BR-COLLAB-05-012
	}{ // slithub: BR-COLLAB-05-012
		{"code write + wiki read, wiki push", perm.AccessModeWrite, perm.AccessModeRead, true, false},  // slithub: BR-COLLAB-05-012
		{"code write + wiki read, code push", perm.AccessModeWrite, perm.AccessModeRead, false, true},  // slithub: BR-COLLAB-05-012
		{"wiki write + code read, wiki push", perm.AccessModeRead, perm.AccessModeWrite, true, true},   // slithub: BR-COLLAB-05-012
		{"wiki write + code read, code push", perm.AccessModeRead, perm.AccessModeWrite, false, false}, // slithub: BR-COLLAB-05-012
	} { // slithub: BR-COLLAB-05-012
		_, err := db.GetEngine(t.Context()).ID(2).Cols("authorize").Update(&organization.Team{AccessMode: perm.AccessModeRead}) // team mode is the floor of every unit mode // slithub: BR-COLLAB-05-012
		require.NoError(t, err, c.name)                                                                                         // slithub: BR-COLLAB-05-012
		for typ, mode := range map[unit.Type]perm.AccessMode{unit.TypeCode: c.code, unit.TypeWiki: c.wiki} {                    // slithub: BR-COLLAB-05-012
			_, err = db.GetEngine(t.Context()).Where("team_id = ? AND type = ?", 2, typ).Cols("access_mode").Update(&organization.TeamUnit{AccessMode: mode}) // slithub: BR-COLLAB-05-012
			require.NoError(t, err, c.name)                                                                                                                   // slithub: BR-COLLAB-05-012
		} // slithub: BR-COLLAB-05-012
		ctx, resp, closeRepo := wikiPushCtxFor(t, c.isWiki, "org3", "repo3", 4) // slithub: BR-COLLAB-05-012
		assert.Equal(t, c.want, ctx.canWriteCodeRef(master), c.name)            // slithub: BR-COLLAB-05-012
		assert.Equal(t, c.want, ctx.assertCanWriteRef(master), c.name)          // slithub: BR-COLLAB-05-012
		assert.Equal(t, !c.want, ctx.Written(), c.name)                         // slithub: BR-COLLAB-05-012
		if !c.want {                                                            // slithub: BR-COLLAB-05-012
			assert.Equal(t, http.StatusForbidden, resp.Code, c.name) // slithub: BR-COLLAB-05-012
		} // slithub: BR-COLLAB-05-012
		closeRepo() // slithub: BR-COLLAB-05-012
	} // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012
