// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	slithub_adminflag "gitea.dev/services/slithub/adminflag"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setBlockAdminSync(t *testing.T, on bool) {
	t.Helper()
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySAMLBlockAdminSync, Value: on}})
}

func managedUser(t *testing.T, name string, src *auth.Source, admin bool) *user_model.User {
	t.Helper()
	u := &user_model.User{Name: name, Email: name + "@example.com", LoginType: auth.SAML, LoginSource: src.ID, LoginName: "p-" + name, IsAdmin: admin}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
}

func TestSyncAdmin(t *testing.T) {
	prepare(t)
	inst := newSAMLSource(t, "idp-admin")
	_, _, orgSrc := orgSource(t)
	n := 0
	stored := func(u *user_model.User) bool {
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID}).IsAdmin
	}
	cases := []struct {
		name    string
		blockOn bool
		value   string
		admin   bool // flag before
		src     *auth.Source
		managed bool
		want    bool
		events  int
	}{
		{"a default on grants nothing", true, "true", false, inst, true, false, 0},
		{"b off grants", false, "true", false, inst, true, true, 1},
		{"c off, absent attribute changes nothing", false, "", true, inst, true, true, 0},
		{"d off, not a boolean changes nothing", false, "yes", false, inst, true, false, 0},
		{"e off removes", false, "false", true, inst, true, false, 1},
		{"f off, organisation source never decides", false, "true", false, orgSrc, true, false, 0},
		{"g off, linked account never decided", false, "true", false, inst, false, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n++
			setBlockAdminSync(t, c.blockOn)
			name := "sa-" + string(rune('a'+n))
			var u *user_model.User
			if c.managed {
				u = managedUser(t, name, c.src, c.admin)
			} else {
				u = &user_model.User{Name: name, Email: name + "@example.com", IsAdmin: c.admin}
				require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
				u = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
				link(t, u, c.src, "p-"+name)
			}
			before := len(events(t, slithub_adminflag.ActionUserPromote)) + len(events(t, slithub_adminflag.ActionUserDemote))
			require.NoError(t, SyncAdmin(t.Context(), c.src, u, c.value))
			assert.Equal(t, c.want, stored(u))
			assert.Equal(t, before+c.events, len(events(t, slithub_adminflag.ActionUserPromote))+len(events(t, slithub_adminflag.ActionUserDemote)))
		})
	}
	t.Run("h the last regular administrator is not demoted", func(t *testing.T) {
		setBlockAdminSync(t, false)
		_, err := db.GetEngine(t.Context()).Exec("UPDATE `user` SET is_admin = ?", false)
		require.NoError(t, err)
		u := managedUser(t, "sa-last", inst, true)
		require.NoError(t, SyncAdmin(t.Context(), inst, u, "false"))
		assert.True(t, stored(u))
	})
}

// TestSyncAdminGhostActor (RD-8): an assertion-made change is recorded by the Ghost user, also while the
// user is signed in at the ACS.
func TestSyncAdminGhostActor(t *testing.T) {
	prepare(t)
	inst := newSAMLSource(t, "idp-admin-ghost")
	for i, c := range []struct {
		value  string
		before bool
		action audit_model.Action
	}{{"true", false, slithub_adminflag.ActionUserPromote}, {"false", true, slithub_adminflag.ActionUserDemote}} {
		setBlockAdminSync(t, false)
		_, err := db.GetEngine(t.Context()).Exec("UPDATE `user` SET is_admin = ? WHERE id <> 0", false)
		require.NoError(t, err)
		u := managedUser(t, "sa-ghost"+string(rune('a'+i)), inst, c.before)
		if c.before {
			managedUser(t, "sa-ghost-keep", inst, true) // keeps a regular administrator
		}
		ctx, _ := contexttest.MockContext(t, "/-/saml/acs")
		ctx.Data[middleware.ContextDataKeySignedUser] = u
		n, nUp := len(events(t, c.action)), len(events(t, audit_model.UserAdmin))
		require.NoError(t, SyncAdmin(ctx, inst, u, c.value))
		assert.Equal(t, !c.before, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID}).IsAdmin)
		for _, es := range [][]*audit_model.Event{events(t, c.action)[n:], events(t, audit_model.UserAdmin)[nUp:]} {
			require.Len(t, es, 1)
			assert.EqualValues(t, -1, es[0].ActorID)
		}
	}
}
