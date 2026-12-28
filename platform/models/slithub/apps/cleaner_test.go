// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/slithub/share"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	_ "gitea.dev/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func rows(t *testing.T, bean any, cond string, args ...any) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where(cond, args...).Count(bean)
	require.NoError(t, err)
	return n
}

func insertApp(t *testing.T, ownerID int64, name string) (*App, *user_model.User) {
	t.Helper()
	bot := &user_model.User{Name: name + "-bot", LowerName: name + "-bot", Email: name + "-bot@noreply.example.org", Type: user_model.UserTypeBot}
	require.NoError(t, db.Insert(t.Context(), bot))
	app := &App{OwnerID: ownerID, Name: name, LowerName: name, Visibility: VisibilityPublic, BotID: bot.ID}
	require.NoError(t, db.Insert(t.Context(), app))
	return app, bot
}

func insertHook(t *testing.T, repoID, ownerID int64) int64 {
	t.Helper()
	w := &webhook_model.Webhook{RepoID: repoID, OwnerID: ownerID, URL: "http://localhost:9/hook", ContentType: webhook_model.ContentTypeJSON, Type: "gitea"}
	require.NoError(t, db.Insert(t.Context(), w))
	return w.ID
}

// insertInstallation installs app on the account for one repository with a minted token and the bot's access.
func insertInstallation(t *testing.T, app *App, accountID int64, target string, repoID int64) (*Installation, int64, []int64) {
	t.Helper()
	ctx := t.Context()
	inst := &Installation{AppID: app.ID, AccountID: accountID, Target: target, OwnerHookID: insertHook(t, 0, accountID)}
	require.NoError(t, db.Insert(ctx, inst))
	row := &InstallationRepo{InstallationID: inst.ID, RepoID: repoID, WebhookID: insertHook(t, repoID, 0)}
	require.NoError(t, db.Insert(ctx, row))
	at := &auth_model.AccessToken{UID: app.BotID, Name: "installation-" + target}
	require.NoError(t, auth_model.NewAccessToken(ctx, at))
	require.NoError(t, db.Insert(ctx, &slithub_credential_model.TokenExpiry{TokenID: at.ID, ExpiresUnix: timeutil.TimeStampNow() + 3600}))
	require.NoError(t, tokenscope.SaveRestriction(ctx, &tokenscope.Restriction{TokenID: at.ID, OwnerID: accountID, RepoIDs: []int64{repoID}}))
	require.NoError(t, db.Insert(ctx, &Token{TokenID: at.ID, InstallationID: inst.ID}))
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repoID, UserID: app.BotID, Mode: perm.AccessModeWrite}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: repoID, UserID: app.BotID, Mode: perm.AccessModeWrite}))
	return inst, at.ID, []int64{inst.OwnerHookID, row.WebhookID}
}

// TestCleanerErasedOwner (X13-32): erasing an app owner leaves no app row, webhook, token or bot access.
func TestCleanerErasedOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	app, bot := insertApp(t, 2, "erased-owner-app")
	instOrg, tokOrg, hooksOrg := insertInstallation(t, app, 3, TargetOrganization, 3)
	instUser, tokUser, hooksUser := insertInstallation(t, app, 2, TargetUser, 1)
	require.NoError(t, db.Insert(ctx, &Key{AppID: app.ID, PublicKey: "k", Fingerprint: "f"}))
	require.NoError(t, db.Insert(ctx, &Request{AppID: app.ID, OrgID: 3, RequesterID: 4, Status: StatusPending}))

	_, err := CleanUser(ctx, 2)
	require.NoError(t, err)
	unittest.AssertNotExistsBean(t, &App{ID: app.ID})
	for _, id := range []int64{instOrg.ID, instUser.ID} {
		unittest.AssertNotExistsBean(t, &Installation{ID: id})
		unittest.AssertNotExistsBean(t, &InstallationRepo{InstallationID: id})
		assert.Zero(t, rows(t, new(Token), "installation_id = ?", id))
	}
	unittest.AssertNotExistsBean(t, &Key{AppID: app.ID})
	unittest.AssertNotExistsBean(t, &Request{AppID: app.ID})
	for _, id := range append(hooksOrg, hooksUser...) {
		unittest.AssertNotExistsBean(t, &webhook_model.Webhook{ID: id})
	}
	for _, id := range []int64{tokOrg, tokUser} {
		unittest.AssertNotExistsBean(t, &auth_model.AccessToken{ID: id})
		assert.Zero(t, rows(t, new(slithub_credential_model.TokenExpiry), "token_id = ?", id))
		assert.Zero(t, rows(t, new(tokenscope.Restriction), "token_id = ?", id))
	}
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{UID: bot.ID})
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{UserID: bot.ID})
	unittest.AssertNotExistsBean(t, &access_model.Access{UserID: bot.ID})
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: bot.ID}).ProhibitLogin)
}

// TestDeleteOwnerRows (X13-32): the slithub rows of a deleted organisation go; another organisation's stay.
func TestDeleteOwnerRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, owner := range []int64{3, 17} {
		require.NoError(t, db.Insert(ctx, &share.Share{Kind: share.KindGroup, TargetID: owner, GroupID: 90 + owner, MaxRole: "reader"}))
		require.NoError(t, db.Insert(ctx, &share.SharePolicy{OrgID: owner, PreventSharing: true}))
		require.NoError(t, db.Insert(ctx, &share.Invitation{Kind: share.KindTeam, OrgID: owner, Email: "x13c@example.org"}))
		require.NoError(t, db.Insert(ctx, &ssoenforce.Enforcement{OwnerID: owner, EnforcedUnix: 1}))
		require.NoError(t, db.Insert(ctx, &ssoenforce.Authorization{OwnerID: owner, UserID: 2, Kind: ssoenforce.KindToken, CredentialID: owner, CreatedBy: 2, CreatedUnix: 1}))
		require.NoError(t, db.Insert(ctx, &ssoenforce.Removal{OwnerID: owner, UserID: 2, TeamIDs: "[]", RemovedUnix: 1}))
	}
	require.NoError(t, db.Insert(ctx, &share.Share{Kind: share.KindRepo, TargetID: 1, GroupID: 3, MaxRole: "reader"}))

	_, err := DeleteOwnerRows(ctx, 3)
	require.NoError(t, err)
	unittest.AssertNotExistsBean(t, &share.Share{Kind: share.KindGroup, TargetID: 3})
	unittest.AssertNotExistsBean(t, &share.Share{GroupID: 3})
	assert.Zero(t, rows(t, new(share.SharePolicy), "org_id = 3"))
	unittest.AssertNotExistsBean(t, &share.Invitation{OrgID: 3})
	assert.Zero(t, rows(t, new(ssoenforce.Enforcement), "owner_id = 3"))
	unittest.AssertNotExistsBean(t, &ssoenforce.Authorization{OwnerID: 3})
	unittest.AssertNotExistsBean(t, &ssoenforce.Removal{OwnerID: 3})
	unittest.AssertExistsAndLoadBean(t, &share.Share{Kind: share.KindGroup, TargetID: 17})
	assert.EqualValues(t, 1, rows(t, new(share.SharePolicy), "org_id = 17"))
	unittest.AssertExistsAndLoadBean(t, &share.Invitation{OrgID: 17})
	assert.EqualValues(t, 1, rows(t, new(ssoenforce.Enforcement), "owner_id = 17"))
	unittest.AssertExistsAndLoadBean(t, &ssoenforce.Authorization{OwnerID: 17})
	unittest.AssertExistsAndLoadBean(t, &ssoenforce.Removal{OwnerID: 17})
}

// TestDeleteOwnerRowsDelegation (X15-19, D-143): a deleted organisation leaves no delegation grant or consent naming it.
func TestDeleteOwnerRowsDelegation(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for i, owner := range []int64{3, 17} {
		require.NoError(t, slithub_delegation_model.SetGrant(ctx, &slithub_delegation_model.Grant{ServiceAccountID: 900 + int64(i), OrgID: owner, GrantedBy: 2, CreatedUnix: 1}))
		require.NoError(t, slithub_delegation_model.SetConsent(ctx, 4, owner))
	}
	_, err := DeleteOwnerRows(ctx, 3)
	require.NoError(t, err)
	assert.Zero(t, rows(t, new(slithub_delegation_model.Grant), "org_id = 3"))
	assert.Zero(t, rows(t, new(slithub_delegation_model.Consent), "org_id = 3"))
	assert.EqualValues(t, 1, rows(t, new(slithub_delegation_model.Grant), "org_id = 17"))
	assert.EqualValues(t, 1, rows(t, new(slithub_delegation_model.Consent), "org_id = 17"))
}

// TestRefuseOwnerWithApps (X13-32, D-116): an owner of apps is refused with 409 rule apps naming them.
func TestRefuseOwnerWithApps(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	insertApp(t, 3, "org-app-b")
	insertApp(t, 3, "org-app-a")
	err := RefuseOwnerWithApps(t.Context(), 3, "org3")
	require.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "group: rule apps: org3 owns apps org-app-a, org-app-b; delete them first")
	assert.NoError(t, RefuseOwnerWithApps(t.Context(), 17, "org17"))
}
