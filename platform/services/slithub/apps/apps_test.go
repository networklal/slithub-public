// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	apps_model "gitea.dev/models/slithub/apps"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	repo_service "gitea.dev/services/repository"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func status(t *testing.T, err error) int {
	t.Helper()
	e, ok := AsError(err)
	require.True(t, ok, "%v", err)
	return e.Status
}

func cbs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "http://localhost:9/cb" + strconv.Itoa(i)
	}
	return out
}

func TestEventsFromPermissions(t *testing.T) {
	p, err := ValidatePermissions(map[string]string{"contents": "read"})
	require.NoError(t, err)
	assert.Contains(t, Events(p), "push")
	assert.NotContains(t, Events(p), "issues")
	_, err = ValidateEvents(p, []string{"issues"})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	wide, err := ValidatePermissions(map[string]string{"contents": "read", "issues": "write", "organization_administration": "read", "packages": "read"})
	require.NoError(t, err)
	for _, e := range []string{"issues", "repository", "package"} {
		assert.Contains(t, Events(wide), e)
	}
	assert.Equal(t, "write:issue,read:organization,read:package,read:repository", Scope(wide))
	assert.Equal(t, perm.AccessModeWrite, Mode(wide))
	_, err = ValidatePermissions(map[string]string{"metadata": "write"})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	_, err = ValidatePermissions(map[string]string{"nope": "read"})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
}

func TestPullRequestsNotAboveContents(t *testing.T) {
	_, err := ValidatePermissions(map[string]string{"contents": "read", "pull_requests": "write"})
	e, _ := AsError(err)
	require.NotNil(t, e)
	assert.Contains(t, e.Msg, "pull_requests cannot exceed contents")
	_, err = ValidatePermissions(map[string]string{"contents": "write", "pull_requests": "write"})
	assert.NoError(t, err)
}

func create(t *testing.T, doer *user_model.User, name string, perms map[string]string) *apps_model.App {
	t.Helper()
	app, err := Create(t.Context(), doer, doer, api.CreateSlithubAppOption{Name: name, RedirectURIs: cbs(1), Visibility: "public", DefaultPermissions: perms})
	require.NoError(t, err)
	return app
}

func TestCreateCallbackCap(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	app, err := Create(t.Context(), u, u, api.CreateSlithubAppOption{Name: "cap", RedirectURIs: cbs(10), DefaultPermissions: map[string]string{"contents": "read"}})
	require.NoError(t, err)
	bot := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: app.BotID})
	assert.Equal(t, user_model.UserTypeBot, bot.Type)
	list := cbs(11)
	_, err = Update(t.Context(), u, app.ID, api.EditSlithubAppOption{RedirectURIs: &list})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	_, err = Create(t.Context(), u, u, api.CreateSlithubAppOption{Name: "CAP", DefaultPermissions: map[string]string{"contents": "read"}})
	assert.Equal(t, http.StatusConflict, status(t, err))
}

func TestCreateRefusesAuditor(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), u.ID, true))
	_, err := Create(t.Context(), u, u, api.CreateSlithubAppOption{Name: "aud"})
	assert.Equal(t, http.StatusForbidden, status(t, err))
}

func installOn(t *testing.T, u *user_model.User, app *apps_model.App, repo *repo_model.Repository) *apps_model.Installation {
	t.Helper()
	inst, req, err := Install(t.Context(), u, app.ID, Account{User: u}, []string{repo.Name})
	require.NoError(t, err)
	require.Nil(t, req)
	return inst
}

func TestInstallationAPIRateLimit(t *testing.T) {
	prep(t)
	instanceValues(t, map[string]any{registry.KeyRatelimitAPIInstallationMin: int64(0)})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u, "hourly-limit", map[string]string{"contents": "read"})
	inst := installOn(t, u, app, repo)

	out, err := InstallationAPI(t.Context(), app, inst, "")
	require.NoError(t, err)
	assert.Zero(t, out.RateLimit)

	instanceValues(t, map[string]any{registry.KeyRatelimitAPIInstallationMin: int64(5000)})
	out, err = InstallationAPI(t.Context(), app, inst, "")
	require.NoError(t, err)
	assert.EqualValues(t, 5000, out.RateLimit)
}

func TestInstallCollaborationModeFromSet(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u, "mode", map[string]string{"contents": "read"})
	installOn(t, u, app, repo)
	c := unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: app.BotID})
	assert.Equal(t, perm.AccessModeRead, c.Mode)

	// 005 #5: a raise waits, a reduction applies at once
	raised := map[string]string{"contents": "write", "issues": "read"}
	_, err := Update(t.Context(), u, app.ID, api.EditSlithubAppOption{DefaultPermissions: &raised})
	require.NoError(t, err)
	insts, err := ListInstallations(t.Context(), u, FilterOf(Account{User: u}), 0)
	require.NoError(t, err)
	require.Len(t, insts, 1)
	assert.Equal(t, "read", insts[0].ActivePermissions["contents"])
	assert.Equal(t, "write", insts[0].PendingPermissions["contents"])

	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	_, err = ApprovePermissions(t.Context(), other, Filter{Any: true}, insts[0].ID)
	assert.Equal(t, http.StatusForbidden, status(t, err))
	got, err := ApprovePermissions(t.Context(), u, FilterOf(Account{User: u}), insts[0].ID)
	require.NoError(t, err)
	assert.Equal(t, "write", got.ActivePermissions["contents"])
	c = unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: app.BotID})
	assert.Equal(t, perm.AccessModeWrite, c.Mode)

	lower := map[string]string{"contents": "read"}
	_, err = Update(t.Context(), u, app.ID, api.EditSlithubAppOption{DefaultPermissions: &lower})
	require.NoError(t, err)
	insts, err = ListInstallations(t.Context(), u, FilterOf(Account{User: u}), 0)
	require.NoError(t, err)
	assert.Equal(t, "read", insts[0].ActivePermissions["contents"])
	assert.Nil(t, insts[0].PendingPermissions)
}

func sign(t *testing.T, appID int64, pemKey string, ttl time.Duration) string {
	t.Helper()
	block, _ := pem.Decode([]byte(pemKey))
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)
	now := time.Now()
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:   strconv.FormatInt(appID, 10),
		IssuedAt: jwt.NewNumericDate(now.Add(-30 * time.Second)), ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}).SignedString(key)
	require.NoError(t, err)
	return s
}

func TestMintNarrowsNeverWidens(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u, "mint", map[string]string{"contents": "read", "issues": "read"})
	inst := installOn(t, u, app, repo)
	k, err := AddKey(t.Context(), u, app.ID)
	require.NoError(t, err)
	tok, err := Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{Permissions: map[string]string{"contents": "read"}})
	require.NoError(t, err)
	assert.NotContains(t, tok.Permissions, "issues")
	assert.Equal(t, []string{repo.FullName()}, tok.Repositories)
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{Permissions: map[string]string{"contents": "write"}})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))

	// lifetime bound and deleted key
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, time.Hour), inst.ID, api.CreateSlithubAppTokenOption{})
	assert.Equal(t, http.StatusUnauthorized, status(t, err))
	require.NoError(t, DeleteKey(t.Context(), u, app.ID, k.ID))
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{})
	assert.Equal(t, http.StatusUnauthorized, status(t, err))

	// uninstall removes collaborations, webhooks and tokens
	require.NoError(t, Uninstall(t.Context(), u, FilterOf(Account{User: u}), inst.ID))
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: app.BotID})
	n, err := db.GetEngine(t.Context()).Where("installation_id = ?", inst.ID).Count(new(apps_model.Token))
	require.NoError(t, err)
	assert.Zero(t, n)
}

func prep(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	setting.Service.NoReplyAddress = "noreply.example.org"
}

// X12c item 2: app_update records URLs as scheme and host with change markers and the secret as a marker.
func TestUpdateAuditsURLsAndSecretMarker(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	app, err := Create(t.Context(), u, u, api.CreateSlithubAppOption{
		Name: "audit-urls", Visibility: "public", DefaultPermissions: map[string]string{"contents": "read"},
		WebhookURL: "http://localhost:9/old-hook?k=1", SetupURL: "http://localhost:9/setup", RedirectURIs: []string{"http://localhost:9/cb0"}, WebhookSecret: "x12c-test-one",
	})
	require.NoError(t, err)
	newHook, newSetup, newCbs, newSecret := "http://127.0.0.1:9/new-hook", "http://localhost:9/setup2", []string{"http://localhost:9/cb1"}, "x12c-test-two"
	_, err = Update(t.Context(), u, app.ID, api.EditSlithubAppOption{WebhookURL: &newHook, SetupURL: &newSetup, RedirectURIs: &newCbs, WebhookSecret: &newSecret})
	require.NoError(t, err)
	latest := func() (before, after map[string]any, raw string) {
		e := &audit_model.Event{}
		has, err := db.GetEngine(t.Context()).Where("action = ?", ActionAppUpdate).Desc("id").Get(e)
		require.NoError(t, err)
		require.True(t, has)
		m := audit_model.DecodeMetadata(e.Metadata)
		before, _ = m["before"].(map[string]any)
		after, _ = m["after"].(map[string]any)
		require.NotNil(t, before)
		require.NotNil(t, after)
		return before, after, e.Metadata
	}
	before, after, raw := latest()
	assert.Equal(t, "http://localhost:9", before["webhook_url"])
	assert.Equal(t, "http://127.0.0.1:9", after["webhook_url"])
	assert.Equal(t, "changed", after["webhook_url_path"])
	assert.Equal(t, "changed", after["webhook_url_query"])
	assert.Equal(t, "changed", after["setup_url_path"])
	assert.Equal(t, "changed", after["callback_urls_detail"])
	assert.Equal(t, "changed", after["webhook_secret"])
	assert.Equal(t, "changed", before["webhook_secret"])
	for _, s := range []string{"x12c-test-one", "x12c-test-two", "old-hook", "new-hook"} {
		assert.NotContains(t, raw, s)
	}
	desc := "only the description"
	_, err = Update(t.Context(), u, app.ID, api.EditSlithubAppOption{Description: &desc})
	require.NoError(t, err)
	_, after, _ = latest()
	assert.Equal(t, "unchanged", after["webhook_secret"])
	assert.NotContains(t, after, "webhook_url_path")
}

func latestTokenID(t *testing.T, instID int64) int64 {
	t.Helper()
	tok := &apps_model.Token{}
	has, err := db.GetEngine(t.Context()).Where("installation_id = ?", instID).Desc("token_id").Get(tok)
	require.NoError(t, err)
	require.True(t, has)
	return tok.TokenID
}

func countTokens(t *testing.T, instID int64) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("installation_id = ?", instID).Count(new(apps_model.Token))
	require.NoError(t, err)
	return n
}

func ruleMsg(t *testing.T, err error) string {
	t.Helper()
	e, ok := AsError(err)
	require.True(t, ok, "%v", err)
	assert.Equal(t, http.StatusUnprocessableEntity, e.Status)
	return e.Msg
}

// X12c item 3: an instance installation token is restricted to one owner and the installation's repositories.
func TestMintInstanceSeveralOwners(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	app := create(t, u, "inst-mint", map[string]string{"contents": "read"})
	inst, req, err := Install(t.Context(), admin, app.ID, Account{}, []string{repo1.FullName()})
	require.NoError(t, err)
	require.Nil(t, req)
	k, err := AddKey(t.Context(), u, app.ID)
	require.NoError(t, err)
	signed := func() string { return sign(t, app.ID, k.PrivateKey, 5*time.Minute) }

	_, err = Mint(t.Context(), signed(), inst.ID, api.CreateSlithubAppTokenOption{})
	require.NoError(t, err)
	r, err := tokenscope.GetRestriction(t.Context(), latestTokenID(t, inst.ID))
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, int64(2), r.OwnerID)
	assert.Equal(t, []int64{repo1.ID}, r.RepoIDs)

	_, _, err = Install(t.Context(), admin, app.ID, Account{}, []string{repo3.FullName()})
	require.NoError(t, err)
	n := countTokens(t, inst.ID)
	_, err = Mint(t.Context(), signed(), inst.ID, api.CreateSlithubAppTokenOption{})
	assert.Contains(t, ruleMsg(t, err), "repositories: rule required")
	assert.Equal(t, n, countTokens(t, inst.ID))

	_, err = Mint(t.Context(), signed(), inst.ID, api.CreateSlithubAppTokenOption{Repositories: []string{repo1.FullName()}})
	require.NoError(t, err)
	r, err = tokenscope.GetRestriction(t.Context(), latestTokenID(t, inst.ID))
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, int64(2), r.OwnerID)
	assert.Equal(t, []int64{repo1.ID}, r.RepoIDs)

	_, err = Mint(t.Context(), signed(), inst.ID, api.CreateSlithubAppTokenOption{Repositories: []string{repo1.FullName(), repo3.FullName()}})
	assert.Contains(t, ruleMsg(t, err), "repositories: rule owner")
}

// X12c item 3: a mint with no repository left is refused.
func TestMintRefusesEmptyInstallation(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u, "empty-mint", map[string]string{"contents": "read"})
	inst := installOn(t, u, app, repo)
	_, err := db.GetEngine(t.Context()).Where("installation_id = ?", inst.ID).Cols("repo_id").Update(&apps_model.InstallationRepo{RepoID: 999999})
	require.NoError(t, err)
	k, err := AddKey(t.Context(), u, app.ID)
	require.NoError(t, err)
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{})
	assert.Contains(t, ruleMsg(t, err), "the installation has no repositories")
	assert.Zero(t, countTokens(t, inst.ID))
}

// X12c item 4: metadata maps to no token scope.
func TestScopeMetadataGivesNoScope(t *testing.T) {
	assert.Equal(t, "read:issue", Scope(apps_model.Permissions{"metadata": "read", "issues": "read"}))
	assert.Equal(t, "read:repository", Scope(apps_model.Permissions{"metadata": "read", "contents": "read"}))
	assert.Empty(t, Scope(apps_model.Permissions{"metadata": "read"}))
}

// X12c item 4: a narrowed mint keeps pull_requests at or below contents.
func TestMintRefusesPullRequestsWithoutContents(t *testing.T) {
	prep(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u, "pr-mint", map[string]string{"contents": "read", "pull_requests": "read"})
	inst := installOn(t, u, app, repo)
	k, err := AddKey(t.Context(), u, app.ID)
	require.NoError(t, err)
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{Permissions: map[string]string{"pull_requests": "read"}})
	assert.Contains(t, ruleMsg(t, err), "permissions: rule pull_requests")
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{Permissions: map[string]string{"contents": "read", "pull_requests": "read"}})
	require.NoError(t, err)
}

// --- X13c (contract X13c-review-sixty-apps-platform) ---

func instanceValues(t *testing.T, kv map[string]any) {
	t.Helper()
	vals := []registry.Value{}
	for k, v := range kv {
		vals = append(vals, registry.Value{ScopeKind: registry.ScopeInstance, Key: k, Value: v})
	}
	registry.Replace(vals)
	t.Cleanup(func() { registry.Replace(nil) }) // A-88
}

func loadUser(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

// repoAdmin makes user 4 (a member of org3, no owner) an administrator of org3/repo32.
func repoAdmin(t *testing.T) (*user_model.User, *user_model.User, *repo_model.Repository) {
	t.Helper()
	u4, org3 := loadUser(t, 4), loadUser(t, 3)
	repo32 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(t.Context(), repo32, u4, perm.AccessModeAdmin))
	return u4, org3, repo32
}

func latestEvent(t *testing.T, action any) (before, after map[string]any, raw string) {
	t.Helper()
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", action).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has)
	m := audit_model.DecodeMetadata(e.Metadata)
	before, _ = m["before"].(map[string]any)
	after, _ = m["after"].(map[string]any)
	return before, after, e.Metadata
}

// X13-28: approval re-checks the app's visibility; denial does not.
func TestDecideRechecksVisibility(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	u4, org3, repo32 := repoAdmin(t)
	app := create(t, u2, "vis-recheck", map[string]string{"contents": "read"})
	req, err := Request(t.Context(), u4, app.ID, org3, []string{repo32.Name})
	require.NoError(t, err)
	private := apps_model.VisibilityPrivate
	_, err = Update(t.Context(), u2, app.ID, api.EditSlithubAppOption{Visibility: &private})
	require.NoError(t, err)
	_, err = Decide(t.Context(), u2, org3, req.ID, true)
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.Contains(t, err.Error(), "app_id: rule visibility")
	unittest.AssertNotExistsBean(t, &apps_model.Installation{AppID: app.ID})
	assert.Equal(t, apps_model.StatusPending, unittest.AssertExistsAndLoadBean(t, &apps_model.Request{ID: req.ID}).Status)
}

// X13-28: a non-owner gets the same refusal for an unreadable repository as for a missing one.
func TestInstallNameGate(t *testing.T) {
	prep(t)
	instanceValues(t, map[string]any{registry.KeyAppsInstallApproval: false}) // precondition stated, restored (A-88)
	u2 := loadUser(t, 2)
	u4, org3, repo32 := repoAdmin(t)
	var hidden *repo_model.Repository
	for _, id := range []int64{3, 5} {
		r := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		p, err := access_model.GetDoerRepoPermission(t.Context(), r, u4)
		require.NoError(t, err)
		if !p.HasAnyUnitAccessOrPublicAccess() {
			hidden = r
			break
		}
	}
	require.NotNil(t, hidden, "a private repository of org3 that user 4 cannot read")
	app := create(t, u2, "name-gate", map[string]string{"contents": "read"})
	_, _, errHidden := Install(t.Context(), u4, app.ID, Account{User: org3}, []string{repo32.Name, hidden.Name})
	_, _, errMissing := Install(t.Context(), u4, app.ID, Account{User: org3}, []string{repo32.Name, "no-such-repo"})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, errHidden))
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, errMissing))
	assert.Equal(t, strings.ReplaceAll(errMissing.Error(), "no-such-repo", "NAME"), strings.ReplaceAll(errHidden.Error(), hidden.Name, "NAME"))
	// the owner names it
	_, _, err := Install(t.Context(), u2, app.ID, Account{User: org3}, []string{hidden.Name})
	assert.NoError(t, err)
}

// X13-29: mints per installation are limited; another installation of the app keeps its own count.
func TestMintInstallationLimit(t *testing.T) {
	prep(t)
	u2, org3 := loadUser(t, 2), loadUser(t, 3)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u2, "mint-limit", map[string]string{"contents": "read"})
	inst1 := installOn(t, u2, app, repo1)
	inst2, _, err := Install(t.Context(), u2, app.ID, Account{User: org3}, []string{"repo3"})
	require.NoError(t, err)
	k, err := AddKey(t.Context(), u2, app.ID)
	require.NoError(t, err)
	used := func(id int64) int64 {
		u, _ := slithub_ratelimit.Peek("app_mint_installation", "i:"+strconv.FormatInt(id, 10))
		return u.Used
	}
	// the window store is per process and installation IDs repeat between tests: count from what is used
	u1 := used(inst1.ID)
	limit := max(u1, used(inst2.ID)) + 2
	instanceValues(t, map[string]any{registry.KeyRatelimitAppMintInstallationLimit: limit})
	for range limit - u1 {
		_, err := Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst1.ID, api.CreateSlithubAppTokenOption{})
		require.NoError(t, err)
	}
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst1.ID, api.CreateSlithubAppTokenOption{})
	var re *slithub_ratelimit.RefusedError
	require.ErrorAs(t, err, &re)
	assert.Contains(t, err.Error(), "ratelimit.app_mint_installation")
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst2.ID, api.CreateSlithubAppTokenOption{})
	assert.NoError(t, err)
}

// X13-33: two installations of one app on one repository share the bot collaboration at the higher mode.
func TestBotModeOverInstallations(t *testing.T) {
	prep(t)
	u2, admin, org3 := loadUser(t, 2), loadUser(t, 1), loadUser(t, 3)
	app := create(t, u2, "bot-mode", map[string]string{"contents": "write"})
	orgInst, _, err := Install(t.Context(), u2, app.ID, Account{User: org3}, []string{"repo3"})
	require.NoError(t, err)
	instInst, _, err := Install(t.Context(), admin, app.ID, Account{}, []string{"org3/repo3"})
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(instInst.ID).Cols("permissions").Update(&apps_model.Installation{Permissions: apps_model.Encode(apps_model.Permissions{"contents": "read"})})
	require.NoError(t, err)
	collab := func() *repo_model.Collaboration {
		c := &repo_model.Collaboration{}
		has, err := db.GetEngine(t.Context()).Where("repo_id = 3 AND user_id = ?", app.BotID).Get(c)
		require.NoError(t, err)
		if !has {
			return nil
		}
		return c
	}
	require.NotNil(t, collab())
	assert.Equal(t, perm.AccessModeWrite, collab().Mode)
	require.NoError(t, Uninstall(t.Context(), u2, FilterOf(Account{User: org3}), orgInst.ID))
	require.NotNil(t, collab())
	assert.Equal(t, perm.AccessModeRead, collab().Mode)
	require.NoError(t, Uninstall(t.Context(), admin, Filter{Any: true}, instInst.ID))
	assert.Nil(t, collab())
}

// X13-42: a stored secret that no longer decrypts is replaced and audited as changed.
func TestUpdateUndecryptableSecret(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	app, err := Create(t.Context(), u2, u2, api.CreateSlithubAppOption{
		Name: "undecryptable", Visibility: "public", DefaultPermissions: map[string]string{"contents": "read"},
		RedirectURIs: cbs(1), WebhookURL: "http://localhost:9/hook", WebhookSecret: "x13c-test-one",
	})
	require.NoError(t, err)
	foreign, err := secret.EncryptSecret("x13c-another-key", "x13c-test-one")
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(app.ID).Cols("webhook_secret").Update(&apps_model.App{WebhookSecret: foreign})
	require.NoError(t, err)
	newSecret := "x13c-test-two"
	_, err = Update(t.Context(), u2, app.ID, api.EditSlithubAppOption{WebhookSecret: &newSecret})
	require.NoError(t, err)
	stored := unittest.AssertExistsAndLoadBean(t, &apps_model.App{ID: app.ID})
	plain, err := secret.DecryptSecret(setting.SecretKey, stored.WebhookSecret)
	require.NoError(t, err)
	assert.Equal(t, newSecret, plain)
	before, after, raw := latestEvent(t, ActionAppUpdate)
	assert.Equal(t, "changed", before["webhook_secret"])
	assert.Equal(t, "changed", after["webhook_secret"])
	assert.NotContains(t, raw, "x13c-test")
}

// X13-42: a changed userinfo or fragment gets its own marker; neither value is recorded.
func TestUpdateMarksUserinfoAndFragment(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	app, err := Create(t.Context(), u2, u2, api.CreateSlithubAppOption{
		Name: "userinfo", Visibility: "public", DefaultPermissions: map[string]string{"contents": "read"},
		RedirectURIs: cbs(1), WebhookURL: "https://a:b@h/p",
	})
	require.NoError(t, err)
	hook := "https://c:d@h/p#x"
	_, err = Update(t.Context(), u2, app.ID, api.EditSlithubAppOption{WebhookURL: &hook})
	require.NoError(t, err)
	before, after, raw := latestEvent(t, ActionAppUpdate)
	for _, m := range []map[string]any{before, after} {
		assert.Equal(t, "changed", m["webhook_url_userinfo"])
		assert.Equal(t, "changed", m["webhook_url_fragment"])
		assert.NotContains(t, m, "webhook_url_path")
	}
	assert.NotContains(t, raw, "a:b")
	assert.NotContains(t, raw, "c:d")
}

// X13-57: a lifetime stored above the cap is read as 60 minutes.
func TestMintCapsStoredLifetime(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u2, "cap-life", map[string]string{"contents": "read"})
	inst := installOn(t, u2, app, repo1)
	k, err := AddKey(t.Context(), u2, app.ID)
	require.NoError(t, err)
	instanceValues(t, map[string]any{registry.KeyAppsTokenMinutes: int64(120)}) // a row stored before the cap
	start := time.Now()
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{})
	require.NoError(t, err)
	exp := &slithub_credential_model.TokenExpiry{}
	has, err := db.GetEngine(t.Context()).Where("token_id = ?", latestTokenID(t, inst.ID)).Get(exp)
	require.NoError(t, err)
	require.True(t, has)
	assert.LessOrEqual(t, int64(exp.ExpiresUnix), start.Add(60*time.Minute).Unix()+1)
}

// X13-58: lowering a permission deletes the live tokens wider than the new set.
func TestReductionEndsWiderTokens(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	app := create(t, u2, "reduce", map[string]string{"contents": "write"})
	inst := installOn(t, u2, app, repo1)
	k, err := AddKey(t.Context(), u2, app.ID)
	require.NoError(t, err)
	_, err = Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{})
	require.NoError(t, err)
	old := latestTokenID(t, inst.ID)
	lower := map[string]string{"contents": "read"}
	_, err = Update(t.Context(), u2, app.ID, api.EditSlithubAppOption{DefaultPermissions: &lower})
	require.NoError(t, err)
	n, err := db.GetEngine(t.Context()).Where("token_id = ?", old).Count(new(apps_model.Token))
	require.NoError(t, err)
	assert.Zero(t, n)
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{ID: old})
	tok, err := Mint(t.Context(), sign(t, app.ID, k.PrivateKey, 5*time.Minute), inst.ID, api.CreateSlithubAppTokenOption{})
	require.NoError(t, err)
	assert.Equal(t, "read", tok.Permissions["contents"])
	at := unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: latestTokenID(t, inst.ID)})
	assert.Equal(t, auth_model.AccessTokenScope("read:repository"), at.Scope)
}

// S34 debt: apps.max_per_owner caps the apps of one owner.
func TestCreateMaxPerOwner(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	instanceValues(t, map[string]any{registry.KeyAppsMaxPerOwner: int64(1)})
	create(t, u2, "max-one", map[string]string{"contents": "read"})
	_, err := Create(t.Context(), u2, u2, api.CreateSlithubAppOption{Name: "max-two", RedirectURIs: cbs(1), Visibility: "public", DefaultPermissions: map[string]string{"contents": "read"}})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	assert.Contains(t, err.Error(), "rule max_per_owner")
}

// S34 debt: with approval on, a repository administrator gets a request, no installation.
func TestInstallRepoAdminWithApproval(t *testing.T) {
	prep(t)
	u4, org3, repo32 := repoAdmin(t)
	app := create(t, loadUser(t, 2), "approval-on", map[string]string{"contents": "read"})
	instanceValues(t, map[string]any{registry.KeyAppsInstallApproval: true})
	inst, req, err := Install(t.Context(), u4, app.ID, Account{User: org3}, []string{repo32.Name})
	require.NoError(t, err)
	assert.Nil(t, inst)
	require.NotNil(t, req)
	unittest.AssertNotExistsBean(t, &apps_model.Installation{AppID: app.ID})
}

// S34 debt: an app with an organisation permission needs the owner even with approval off.
func TestInstallOrgPermissionsNeedOwner(t *testing.T) {
	prep(t)
	instanceValues(t, map[string]any{registry.KeyAppsInstallApproval: false}) // "even with approval off", restored (A-88)
	u4, org3, repo32 := repoAdmin(t)
	app := create(t, loadUser(t, 2), "org-perm", map[string]string{"contents": "read", "organization_administration": "read"})
	inst, req, err := Install(t.Context(), u4, app.ID, Account{User: org3}, []string{repo32.Name})
	require.NoError(t, err)
	assert.Nil(t, inst)
	require.NotNil(t, req)
}

// S34 debt: apps.who_may_request decides who may request.
func TestRequestWhoMayRequest(t *testing.T) {
	prep(t)
	u4, org3 := loadUser(t, 4), loadUser(t, 3)
	app := create(t, loadUser(t, 2), "who-may", map[string]string{"contents": "read"})
	instanceValues(t, map[string]any{registry.KeyAppsWhoMayRequest: registry.AppsRequestNobody})
	_, err := Request(t.Context(), u4, app.ID, org3, []string{"repo21"})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	instanceValues(t, map[string]any{registry.KeyAppsWhoMayRequest: registry.AppsRequestRepoAdmins})
	_, err = Request(t.Context(), u4, app.ID, org3, []string{"repo21"})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	// BR-API-04-005 #7 order: a user who administers no repository of org3 gets the rule's 403 before any name resolves.
	_, err = Request(t.Context(), loadUser(t, 5), app.ID, org3, []string{"no-such-repo"})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	instanceValues(t, map[string]any{registry.KeyAppsWhoMayRequest: registry.AppsRequestMembers})
	// X15-32: a user who is not a member of org3 is refused under members.
	_, err = Request(t.Context(), loadUser(t, 5), app.ID, org3, []string{"repo21"})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	// X15-32: a member naming a repository he cannot read gets the same 422 as for a missing one.
	var hidden *repo_model.Repository
	for _, id := range []int64{3, 5} {
		r := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		p, err := access_model.GetDoerRepoPermission(t.Context(), r, u4)
		require.NoError(t, err)
		if !p.HasAnyUnitAccessOrPublicAccess() {
			hidden = r
			break
		}
	}
	require.NotNil(t, hidden, "a private repository of org3 that user 4 cannot read")
	_, errHidden := Request(t.Context(), u4, app.ID, org3, []string{hidden.Name})
	_, errMissing := Request(t.Context(), u4, app.ID, org3, []string{"no-such-repo"})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, errHidden))
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, errMissing))
	assert.Equal(t, strings.ReplaceAll(errMissing.Error(), "no-such-repo", "NAME"), strings.ReplaceAll(errHidden.Error(), hidden.Name, "NAME"))
	req, err := Request(t.Context(), u4, app.ID, org3, []string{"repo21"})
	require.NoError(t, err)
	assert.Equal(t, apps_model.StatusPending, req.Status)
}

// S34 debt: approve installs and is audited, deny installs nothing, a second decision is 409.
func TestDecideApproveDeny(t *testing.T) {
	prep(t)
	u2 := loadUser(t, 2)
	u4, org3, repo32 := repoAdmin(t)
	app := create(t, u2, "decide-a", map[string]string{"contents": "read"})
	req, err := Request(t.Context(), u4, app.ID, org3, []string{repo32.Name})
	require.NoError(t, err)
	_, err = Decide(t.Context(), u2, org3, req.ID, true)
	require.NoError(t, err)
	unittest.AssertExistsAndLoadBean(t, &apps_model.Installation{AppID: app.ID, AccountID: org3.ID})
	_, after, _ := latestEvent(t, ActionAppInstallRequestApprove)
	assert.Equal(t, apps_model.StatusApproved, after["status"])
	_, err = Decide(t.Context(), u2, org3, req.ID, false)
	assert.Equal(t, http.StatusConflict, status(t, err))

	other := create(t, u2, "decide-b", map[string]string{"contents": "read"})
	req2, err := Request(t.Context(), u4, other.ID, org3, []string{repo32.Name})
	require.NoError(t, err)
	_, err = Decide(t.Context(), u2, org3, req2.ID, false)
	require.NoError(t, err)
	unittest.AssertNotExistsBean(t, &apps_model.Installation{AppID: other.ID})
}

// twoRepoInstall installs an app of user 2 with contents read on two new repositories of user 2.
func twoRepoInstall(t *testing.T, name string) (*user_model.User, *apps_model.App, *apps_model.Installation, *repo_model.Repository, *repo_model.Repository) {
	t.Helper()
	u2 := loadUser(t, 2)
	r1, err := repo_service.CreateRepositoryDirectly(t.Context(), u2, u2, repo_service.CreateRepoOptions{Name: name + "-r1"}, true)
	require.NoError(t, err)
	r2, err := repo_service.CreateRepositoryDirectly(t.Context(), u2, u2, repo_service.CreateRepoOptions{Name: name + "-r2"}, true)
	require.NoError(t, err)
	app := create(t, u2, name, map[string]string{"contents": "read"})
	inst, req, err := Install(t.Context(), u2, app.ID, Account{User: u2}, []string{r1.Name, r2.Name})
	require.NoError(t, err)
	require.Nil(t, req)
	return u2, app, inst, r1, r2
}

func instRow(t *testing.T, instID, repoID int64) *apps_model.InstallationRepo {
	t.Helper()
	row := &apps_model.InstallationRepo{}
	has, err := db.GetEngine(t.Context()).Where("installation_id = ? AND repo_id = ?", instID, repoID).Get(row)
	require.NoError(t, err)
	if !has {
		return nil
	}
	return row
}

func hookExists(t *testing.T, id int64) bool {
	t.Helper()
	has, err := db.GetEngine(t.Context()).Table("webhook").Where("id = ?", id).Exist()
	require.NoError(t, err)
	return has
}

func botCollab(t *testing.T, app *apps_model.App, repoID int64) bool {
	t.Helper()
	has, err := db.GetEngine(t.Context()).Where("repo_id = ? AND user_id = ?", repoID, app.BotID).Exist(new(repo_model.Collaboration))
	require.NoError(t, err)
	return has
}

// TestLiveReposDropsTransferredRepository (X15-28, D-167): a row whose repository left the installation's account is
// dropped at the next use with its webhook and the bot collaboration.
func TestLiveReposDropsTransferredRepository(t *testing.T) {
	prep(t)
	_, app, inst, r1, r2 := twoRepoInstall(t, "x16e-live")
	row2 := instRow(t, inst.ID, r2.ID)
	require.NotNil(t, row2)
	require.NotZero(t, row2.WebhookID)
	require.True(t, hookExists(t, row2.WebhookID))
	require.True(t, botCollab(t, app, r2.ID))
	_, err := db.GetEngine(t.Context()).ID(r2.ID).Cols("owner_id").Update(&repo_model.Repository{OwnerID: 4})
	require.NoError(t, err)

	rows, err := liveRepos(t.Context(), inst)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, r1.ID, rows[0].repo.ID)
	assert.Nil(t, instRow(t, inst.ID, r2.ID))
	assert.False(t, hookExists(t, row2.WebhookID))
	assert.False(t, botCollab(t, app, r2.ID))
	assert.NotNil(t, instRow(t, inst.ID, r1.ID))
	assert.True(t, botCollab(t, app, r1.ID))
}

// TestTransferDropsInstallationRepository (X15-28, D-167): a transfer drops the repository from the user
// installation inside the transfer; the other repository keeps row, webhook and collaboration; an instance
// installation on the same repository keeps its row.
func TestTransferDropsInstallationRepository(t *testing.T) {
	prep(t)
	u2, app, inst, r1, r2 := twoRepoInstall(t, "x16e-xfer")
	admin := loadUser(t, 1)
	other := create(t, u2, "x16e-xfer-inst", map[string]string{"contents": "read"})
	instInst, _, err := Install(t.Context(), admin, other.ID, Account{}, []string{r2.FullName()})
	require.NoError(t, err)
	row1, row2 := instRow(t, inst.ID, r1.ID), instRow(t, inst.ID, r2.ID)
	require.NotNil(t, row1)
	require.NotNil(t, row2)

	r2 = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r2.ID})
	require.NoError(t, r2.LoadOwner(t.Context()))
	require.NoError(t, repo_service.StartRepositoryTransfer(t.Context(), admin, loadUser(t, 4), r2, nil)) // direct: admin
	assert.Equal(t, int64(4), unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r2.ID}).OwnerID)
	assert.Nil(t, instRow(t, inst.ID, r2.ID))
	assert.False(t, hookExists(t, row2.WebhookID))
	assert.False(t, botCollab(t, app, r2.ID))
	assert.NotNil(t, instRow(t, instInst.ID, r2.ID), "an instance installation spans owners")
	assert.NotNil(t, instRow(t, inst.ID, r1.ID))
	assert.True(t, hookExists(t, row1.WebhookID))
	assert.True(t, botCollab(t, app, r1.ID))
}
