// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	deploytoken_service "gitea.dev/services/slithub/deploytoken"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusalContext is a keys route request of the given doer on the private organisation repo 3.
func refusalContext(t *testing.T, action string, doerID int64, form url.Values) (*context.Context, *httptest.ResponseRecorder) {
	t.Helper()
	ctx, resp := contexttest.MockContext(t, "POST /org3/repo3/settings/keys/"+action)
	contexttest.MockRequestPostForm(ctx.Req, form)
	contexttest.LoadUser(t, ctx, doerID)
	contexttest.LoadRepo(t, ctx, 3)
	return ctx, resp
}

type tokenStore struct {
	Keys   []*deploykey_model.DeployKey
	Sides  []*deploytoken_model.Side
	Events int64
}

// readTokenStore reads every deploy key row, every side row and the count of audit events.
func readTokenStore(t *testing.T) tokenStore {
	t.Helper()
	var s tokenStore
	require.NoError(t, db.GetEngine(t.Context()).OrderBy("id").Find(&s.Keys))
	require.NoError(t, db.GetEngine(t.Context()).OrderBy("id").Find(&s.Sides))
	n, err := db.GetEngine(t.Context()).Count(new(audit_model.Event))
	require.NoError(t, err)
	s.Events = n
	return s
}

// TestDeployTokenRoutesShowServiceRefusals: creation (4.16) and regeneration (4.17) drive each service refusal
// branch through the handlers. The handler shows the refusal message of the service and no token row, side row or
// audit event changes. Synthetic users and fixtures only (U-39).
func TestDeployTokenRoutesShowServiceRefusals(t *testing.T) {
	prepareWebDeployTokenFixture(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // organisation 3, wiki enabled
	require.NoError(t, repo.LoadUnits(ctx))
	require.True(t, repo.UnitEnabled(ctx, unit.TypeWiki), "precondition: the wiki is enabled")
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	teamWriter := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // code and wiki write through team2
	reporter := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 10})

	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	org.Visibility = structs.VisibleTypePrivate
	_, err := db.GetEngine(ctx).ID(org.ID).Cols("visibility").Update(org)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repo.ID, UserID: outsider.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, repo, outsider.ID))
	grant := func(u *user_model.User, base string) {
		t.Helper()
		r, err := slithub_role.CreateRole(ctx, admin, slithub_role.RepoScope(repo), slithub_role.CreateOptions{Name: "dt-" + u.Name, BaseRole: base, Permissions: []string{slithub_role_model.PermManageDeployTokens}})
		require.NoError(t, err)
		require.NoError(t, slithub_role.Assign(ctx, admin, slithub_role.RepoScope(repo), slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: u.Name}, slithub_role.RoleRef{ID: r.ID}))
	}
	grant(reporter, "reporter")

	writeToken, err := deploytoken_service.CreateForRepo(ctx, owner, repo, deploytoken_service.Options{Name: deploytoken_model.ReservedName, Scopes: []string{"write_repository"}})
	require.NoError(t, err)
	registryToken, err := deploytoken_service.CreateForRepo(ctx, owner, repo, deploytoken_service.Options{Name: "registry", Scopes: []string{"write_package_registry"}})
	require.NoError(t, err)

	const (
		rule       = "scopes: rule no_grant_above_doer: "
		notManager = "user should be a repository administrator or hold a role with manage_deploy_tokens"
		codeWrite  = rule + "write_repository needs write access to the code of the repository"
		wikiWrite  = rule + "write_repository needs write access to the wiki of the repository"
		registry   = rule + "write_package_registry needs package write access on the owner of the repository"
	)
	create := url.Values{"title": {"refused-token"}, "is_writable": {"1"}}
	regenerate := func(id int64) url.Values { return url.Values{"id": {strconv.FormatInt(id, 10)}} }

	setTeamWiki := func(mode perm.AccessMode) {
		t.Helper()
		var row organization.TeamUnit
		found, err := db.GetEngine(ctx).Where("team_id = ? AND type = ?", 2, unit.TypeWiki).Get(&row)
		require.NoError(t, err)
		require.True(t, found, "fixture: team2 has a wiki unit row")
		row.AccessMode = mode
		_, err = db.GetEngine(ctx).ID(row.ID).Cols("access_mode").Update(&row)
		require.NoError(t, err)
		// a unit's mode is the larger of its row and the team mode (UnitAccessModeEx), so lower the team mode too; the code unit row keeps write
		_, err = db.GetEngine(ctx).ID(2).Cols("authorize").Update(&organization.Team{AccessMode: mode})
		require.NoError(t, err)
	}
	unitModes := func(u *user_model.User) (code, wiki perm.AccessMode) {
		t.Helper()
		p, err := access_model.GetDoerRepoPermission(ctx, repo, u)
		require.NoError(t, err)
		return p.UnitAccessMode(unit.TypeCode), p.UnitAccessMode(unit.TypeWiki)
	}

	type refusal struct {
		name    string
		doer    *user_model.User
		message string
		before  func()
	}
	cases := []refusal{
		{name: "doer without rights", doer: teamWriter, message: notManager},
		{name: "unit refused: code", doer: reporter, message: codeWrite},
		{name: "unit refused: wiki", doer: teamWriter, message: wikiWrite, before: func() {
			grant(teamWriter, "minimal")
			setTeamWiki(perm.AccessModeRead)
			code, wiki := unitModes(teamWriter)
			require.True(t, code >= perm.AccessModeWrite && wiki == perm.AccessModeRead, "precondition: code write, wiki read")
		}},
		{name: "registry scope refused", doer: outsider, message: registry},
	}
	routes := []struct {
		name   string
		action string
		form   func(registryCase bool) url.Values
		handle func(*context.Context)
	}{
		{"creation", "generate-token", func(bool) url.Values { return create }, DeployKeyGenerateToken},
		{"regeneration", "regenerate-token", func(registryCase bool) url.Values {
			if registryCase {
				return regenerate(registryToken.Key.ID)
			}
			return regenerate(writeToken.Key.ID)
		}, DeployKeyRegenerateToken},
	}
	// case by case: the wiki case grants a role and lowers the team mode, which the later cases keep
	for _, tc := range cases {
		if tc.before != nil {
			tc.before()
		}
		for _, route := range routes {
			if route.name == "creation" && tc.message == registry {
				continue // the keys route form carries no registry scope; the registry rule guards regeneration only
			}
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				before := readTokenStore(t)
				c, resp := refusalContext(t, route.action, tc.doer.ID, route.form(tc.message == registry))
				route.handle(c)

				assert.Equal(t, http.StatusBadRequest, c.Resp.WrittenStatus(), "the refusal is the JSON error of the route")
				var body struct {
					Message string `json:"errorMessage"`
				}
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body), "the refusal body is JSON")
				assert.Equal(t, tc.message, body.Message, "the user sees the message of the service rule")
				assert.Equal(t, before, readTokenStore(t), "no token row, side row or audit event changed")
			})
		}
	}
}
