// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-01-025

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/routers"
	actions_service "gitea.dev/services/actions"
	slithub_runner "gitea.dev/services/slithub/runner"
	"gitea.dev/tests"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithubAdminTwoFactor gives user1 a TOTP row, so the admin group's two-factor guard lets user1 through (4.21).
func slithubAdminTwoFactor(t *testing.T) {
	key, err := totp.Generate(totp.GenerateOpts{SecretSize: 40, Issuer: "gitea-test", AccountName: "user1"})
	require.NoError(t, err)
	tfa := &auth_model.TwoFactor{UID: 1}
	require.NoError(t, tfa.SetSecret(key.Secret()))
	require.NoError(t, auth_model.NewTwoFactor(t.Context(), tfa))
	t.Cleanup(func() { _ = auth_model.DeleteTwoFactorByID(context.Background(), tfa.ID, 1) })
}

// slithubRegistry replaces the cached registry rows and reloads the stored ones afterwards (A-88).
func slithubRegistry(t *testing.T, rows ...registry.Value) {
	registry.Replace(rows)
	t.Cleanup(func() { _ = slithub_setting_model.Load(context.Background()) })
}

// TestSlithubOrgTwoFactorRequirementInvisibleOrg: BR-IAM-01-025 #9 GET /orgs/{org}/two_factor_requirement answers 404
// for an invisible organisation.
func TestSlithubOrgTwoFactorRequirementInvisibleOrg(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/orgs/privated_org/two_factor_requirement"), http.StatusNotFound)
	token := slithubToken(t, "user4", auth_model.AccessTokenScopeReadOrganization)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/orgs/privated_org/two_factor_requirement").AddTokenAuth(token), http.StatusNotFound)
}

// TestSlithubDeleteCurrentTokenKeepsRecord: upstream DELETE /api/v1/token keeps the token as a revoked record with
// one token_revoke event (X10-19, BR-IAM-05-030).
func TestSlithubDeleteCurrentTokenKeepsRecord(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	tok := &auth_model.AccessToken{UID: 2, Name: "x10-delete-current", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	before, err := db.GetEngine(t.Context()).Where("action = ?", "token_revoke").Count(new(audit_model.Event))
	require.NoError(t, err)

	MakeRequest(t, NewRequest(t, "DELETE", "/api/v1/token").AddTokenAuth(tok.Token), http.StatusNoContent)
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: tok.ID})
	rec, err := slithub_credential_model.GetTokenRecord(t.Context(), tok.ID)
	require.NoError(t, err)
	assert.Positive(t, rec.RevokedUnix)
	assert.Equal(t, slithub_credential_model.RevokeReasonOwner, rec.RevokeReason)
	after, err := db.GetEngine(t.Context()).Where("action = ?", "token_revoke").Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Equal(t, before+1, after)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/user").AddTokenAuth(tok.Token), http.StatusUnauthorized)
}

// TestSlithubMembershipsTokenScope: S21 POST /api/v1/orgs/{org}/memberships with a token lacking the organisation
// scope answers 403.
func TestSlithubMembershipsTokenScope(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteRepository)
	req := NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/memberships", &api.SlithubAddMembershipOption{Username: "user5", Role: "member"}).AddTokenAuth(token)
	MakeRequest(t, req, http.StatusForbidden)
}

// TestSlithubMembershipsInvalidRole: S21 an invalid role answers 422 naming the rule.
func TestSlithubMembershipsInvalidRole(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization)
	req := NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/memberships", map[string]string{"username": "user5", "role": "reporter"}).AddTokenAuth(token)
	resp := MakeRequest(t, req, http.StatusUnprocessableEntity)
	assert.Contains(t, resp.Body.String(), "rule role")
}

// TestSlithubServiceAccountTokenNeedsBasicAuth: D-48, a token caller cannot mint a service-account token.
func TestSlithubServiceAccountTokenNeedsBasicAuth(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user1", auth_model.AccessTokenScopeAll)
	req := NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/service_accounts", &api.SlithubCreateServiceAccountOption{Name: "x10-sa"}).AddTokenAuth(token)
	MakeRequest(t, req, http.StatusCreated)
	expires := time.Now().Add(5 * 24 * time.Hour)
	body := &api.CreateAccessTokenOption{Name: "x10-sa-tok", Scopes: []string{"read:repository"}, ExpiresAt: &expires}
	resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/service_accounts/x10-sa/tokens", body).AddTokenAuth(token), http.StatusUnauthorized)
	assert.Contains(t, resp.Body.String(), "auth required")
	MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/service_accounts/x10-sa/tokens", body).AddBasicAuth("user1"), http.StatusCreated)
}

// TestSlithubCredentialWebRoutesRefuseNonAdmin: S22 the credential web routes refuse a non-administrator.
func TestSlithubCredentialWebRoutesRefuseNonAdmin(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	session := loginUser(t, "user2")
	session.MakeRequest(t, NewRequest(t, "GET", "/-/admin/credentials"), http.StatusForbidden)
	session.MakeRequest(t, NewRequest(t, "GET", "/-/admin/credentials/export"), http.StatusForbidden)
	session.MakeRequest(t, NewRequestWithValues(t, "POST", "/-/admin/credentials/bulk_delete", map[string]string{"all_users": "true"}), http.StatusForbidden)
}

// TestSlithubAuditUnknownAction: X9 the unknown-action 422 on /admin/audit/events and
// /repos/{owner}/{repo}/audit/events.
func TestSlithubAuditUnknownAction(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	slithubAdminTwoFactor(t)
	admin := slithubToken(t, "user1", auth_model.AccessTokenScopeAll)
	resp := MakeRequest(t, NewRequest(t, "GET", "/api/v1/admin/audit/events?action=no_such_action").AddTokenAuth(admin), http.StatusUnprocessableEntity)
	assert.Contains(t, resp.Body.String(), "rule action")
	owner := slithubToken(t, "user2", auth_model.AccessTokenScopeReadRepository)
	resp = MakeRequest(t, NewRequest(t, "GET", "/api/v1/repos/user2/repo1/audit/events?action=no_such_action").AddTokenAuth(owner), http.StatusUnprocessableEntity)
	assert.Contains(t, resp.Body.String(), "rule action")
}

// TestSlithubMetricsTokenWhileAnonBucketEmpty: BR-ADMIN-09-001 #4 /metrics answers the token request from outside
// while the api_anon bucket is empty.
func TestSlithubMetricsTokenWhileAnonBucketEmpty(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.Metrics.Enabled, true)()
	defer test.MockVariableValue(&setting.Metrics.Token, "x10-metrics-test")()
	defer test.MockVariableValue(&testWebRoutes, routers.NormalRoutes())()
	slithubRegistry(t,
		registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIAnonPerMinute, Value: int64(1)},
		registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIAnonBurst, Value: int64(1)},
	)
	spent := false
	for range 5 {
		if MakeRequest(t, NewRequest(t, "GET", "/api/v1/version"), NoExpectedStatus).Code == http.StatusTooManyRequests {
			spent = true
			break
		}
	}
	require.True(t, spent, "the anonymous bucket is spent")
	req := NewRequest(t, "GET", "/metrics")
	req.Header.Set("Authorization", "Bearer x10-metrics-test")
	MakeRequest(t, req, http.StatusOK)
}

// TestSlithubFeaturesReadRepositoryToken: BR-PLANS-01-001 #8 GET /api/v1/features with a read:repository token
// answers 403.
func TestSlithubFeaturesReadRepositoryToken(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user2", auth_model.AccessTokenScopeReadRepository)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/features").AddTokenAuth(token), http.StatusForbidden)
}

// TestSlithubNewUserUsesEveryFeature: BR-PLANS-01-001 #7 a new user in a new organisation creates an issue, a pull
// request, a wiki page and a release without an upgrade step.
func TestSlithubNewUserUsesEveryFeature(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	u := &user_model.User{Name: "x10-newuser", Email: "x10-newuser@example.com"}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	token := slithubToken(t, u.Name, auth_model.AccessTokenScopeAll)
	post := func(url string, body any) {
		t.Helper()
		MakeRequest(t, NewRequestWithJSON(t, "POST", url, body).AddTokenAuth(token), http.StatusCreated)
	}
	post("/api/v1/orgs", &api.CreateOrgOption{UserName: "x10-neworg"})
	resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/x10-neworg/repos", &api.CreateRepoOption{Name: "r", AutoInit: true}).AddTokenAuth(token), http.StatusCreated)
	repo := DecodeJSON(t, resp, &api.Repository{})
	base := "/api/v1/repos/x10-neworg/r"
	post(base+"/issues", &api.CreateIssueOption{Title: "x10 issue"})
	post(base+"/contents/x10.txt", &api.CreateFileOptions{FileOptions: api.FileOptions{BranchName: repo.DefaultBranch, NewBranchName: "feature"}, ContentBase64: base64.StdEncoding.EncodeToString([]byte("x10"))})
	post(base+"/pulls", &api.CreatePullRequestOption{Head: "feature", Base: repo.DefaultBranch, Title: "x10 pull"})
	post(base+"/wiki/new", &api.CreateWikiPageOptions{Title: "Home", ContentBase64: base64.StdEncoding.EncodeToString([]byte("x10"))})
	post(base+"/releases", &api.CreateReleaseOption{TagName: "v1", Target: repo.DefaultBranch, Title: "v1"})
}

// TestSlithubAnonymousDeletedRepoRoute: S18 an anonymous request to a deleted-repository route gets the sign-in
// redirect.
func TestSlithubAnonymousDeletedRepoRoute(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	resp := MakeRequest(t, NewRequestWithValues(t, "POST", "/-/admin/repos/deleted/restore", map[string]string{"repo_id": "1"}), http.StatusSeeOther)
	assert.Contains(t, resp.Header().Get("Location"), "/user/login")
}

// TestSlithubAdminDisabledRunnerTakesNoJob: a runner an administrator disabled picks no waiting job (S10).
func TestSlithubAdminDisabledRunnerTakesNoJob(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	user1 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	job := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{Status: actions_model.StatusWaiting})
	runner := &actions_model.ActionRunner{UUID: fmt.Sprintf("x10-runner-%d", job.ID), Name: "x10-runner", RepoID: job.RepoID, AgentLabels: job.RunsOn}
	require.NoError(t, actions_model.CreateRunner(t.Context(), runner))
	require.NoError(t, slithub_runner.SetDisabled(t.Context(), user1, runner, true))
	_, ok, err := actions_service.PickTask(t.Context(), runner)
	require.NoError(t, err)
	assert.False(t, ok)
}
