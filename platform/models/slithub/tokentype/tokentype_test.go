// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokentype

import (
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/deploykey"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/credtype"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var tokenSeq int

func newToken(t *testing.T, uid int64, typ string) *auth_model.AccessToken {
	tokenSeq++
	tok := &auth_model.AccessToken{UID: uid, Name: "s39-" + strconv.Itoa(tokenSeq), Scope: auth_model.AccessTokenScopeAll, Type: typ}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok
}

func newBot(t *testing.T, name string) *user_model.User {
	u := &user_model.User{Name: name, LowerName: name, Email: name + "@example.com", Type: user_model.UserTypeBot}
	require.NoError(t, db.Insert(t.Context(), u))
	return u
}

func TestOfTypes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	of := func(tok *auth_model.AccessToken) string {
		typ, err := Of(ctx, tok)
		require.NoError(t, err)
		return typ
	}

	personal := newToken(t, 2, "")
	assert.Equal(t, credtype.KeyPersonal, of(personal))
	assert.True(t, strings.HasPrefix(personal.Token, "slpat_"))

	fine := newToken(t, 2, credtype.KeyPersonal)
	require.NoError(t, tokenscope.SaveRestriction(ctx, &tokenscope.Restriction{TokenID: fine.ID, OwnerID: 2}))
	assert.Equal(t, credtype.KeyPersonal, of(fine))

	pbot := newBot(t, "s39-project-bot")
	require.NoError(t, tokenscope.InsertResourceToken(ctx, &tokenscope.ResourceToken{UserID: pbot.ID, Kind: tokenscope.KindProject, Role: "reporter", RepoID: 1, CreatedBy: 1}))
	assert.Equal(t, credtype.KeyProject, of(newToken(t, pbot.ID, tokenscope.KindProject)))

	gbot := newBot(t, "s39-group-bot")
	require.NoError(t, tokenscope.InsertResourceToken(ctx, &tokenscope.ResourceToken{UserID: gbot.ID, Kind: tokenscope.KindGroup, Role: "reporter", OrgID: 3, CreatedBy: 1}))
	assert.Equal(t, credtype.KeyGroup, of(newToken(t, gbot.ID, tokenscope.KindGroup)))

	sa := newBot(t, "s39-service-account")
	assert.Equal(t, credtype.KeyServiceAccount, of(newToken(t, sa.ID, credtype.KeyServiceAccount)))

	scim := newToken(t, sa.ID, credtype.KeySCIM)
	require.NoError(t, db.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: sa.ID, TokenID: scim.ID}))
	assert.Equal(t, credtype.KeySCIM, of(scim))
	assert.True(t, strings.HasPrefix(scim.Token, "slscim_"))

	inst := newToken(t, sa.ID, credtype.KeyInstallation)
	require.NoError(t, db.Insert(ctx, &slithub_apps_model.Token{TokenID: inst.ID, InstallationID: 1}))
	assert.Equal(t, credtype.KeyInstallation, of(inst))
	assert.True(t, strings.HasPrefix(inst.Token, "slinst_"))
}

func TestLabelCredential(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tok := newToken(t, 2, "")
	c := "access-token:" + strconv.FormatInt(tok.ID, 10)
	assert.Equal(t, c+" (slpat_)", LabelCredential(t.Context(), c))
	assert.Equal(t, "access-token:999999", LabelCredential(t.Context(), "access-token:999999"))
	assert.Equal(t, "oauth2:1", LabelCredential(t.Context(), "oauth2:1"))
	assert.Empty(t, LabelCredential(t.Context(), ""))
}

func TestKindsAreCatalogueKeys(t *testing.T) {
	assert.Equal(t, credtype.KeyProject, tokenscope.KindProject)
	assert.Equal(t, credtype.KeyGroup, tokenscope.KindGroup)
	assert.Equal(t, credtype.KeyPersonal, tokenscope.TypePersonal)
	assert.Equal(t, credtype.KeyServiceAccount, tokenscope.TypeServiceAccount)
}

func TestDeployAndOAuthPrefixesMatchCatalogue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assert.Equal(t, credtype.Prefix(credtype.KeyDeploy)+"_", deploykey.DeployTokenPrefix)
	app := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1})
	secret, err := app.GenerateClientSecret(t.Context())
	require.NoError(t, err)
	e, ok := credtype.ForValue(secret)
	assert.True(t, ok)
	assert.Equal(t, credtype.KeyOAuthClientSecret, e.Key)
	grant := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Grant{ID: 1})
	code, err := grant.GenerateNewAuthorizationCode(t.Context(), "https://example.com/cb", "", "")
	require.NoError(t, err)
	e, ok = credtype.ForValue(code.Code)
	assert.True(t, ok)
	assert.Equal(t, credtype.KeyOAuthGrantCode, e.Key)
}
