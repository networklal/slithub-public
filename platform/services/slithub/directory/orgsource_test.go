// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"context"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/services/slithub/directory"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeactivateOrgSAMLSources(t *testing.T) {
	t.Run("BR-ORG-01-001 #5 purging an organisation deactivates its SAML source found by OrgID and records auth_source_update", func(t *testing.T) {
		prepare(t)
		ctx := t.Context()
		for _, s := range []struct{ name, cfg string }{{"renamed", `{"OrgID":3}`}, {"org-3", `{"OrgID":0}`}, {"org-30-src", `{"OrgID":30}`}} {
			_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, cfg) VALUES (?, ?, ?, ?)", auth.SAML, s.name, true, s.cfg)
			require.NoError(t, err)
		}
		require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
			return directory.DeactivateOrgSAMLSources(ctx, 3)
		}))

		active := func(name string) bool {
			var on bool
			has, err := db.GetEngine(ctx).Table("login_source").Cols("is_active").Where("name = ?", name).Get(&on)
			require.NoError(t, err)
			require.True(t, has)
			return on
		}
		assert.False(t, active("renamed"), "the organisation's SAML source is found by OrgID and switched off")
		assert.True(t, active("org-3"), "an instance source named org-3 with OrgID 0 stays active")
		assert.True(t, active("org-30-src"), "another organisation's source stays active")

		es := events(t, directory.ActionAuthSourceUpdate)
		require.Len(t, es, 1, "one event, for the organisation's source only")
		assert.Equal(t, "renamed", meta(es[0])["auth_source"])
		assert.Equal(t, true, meta(es[0])["before"].(map[string]any)["is_active"])
		assert.Equal(t, false, meta(es[0])["after"].(map[string]any)["is_active"])
	})
}
