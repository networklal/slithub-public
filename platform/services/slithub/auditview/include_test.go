// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

var testGitAction = audit_model.Define("git_s40test", "A Git event of the include test.")

func TestResolveInclude(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	assert.Contains(t, gitActions(), string(testGitAction)) // the git_* events of other packages are not linked here
	for _, a := range gitActions() {
		assert.Regexp(t, `^git_`, a)
	}
	for _, inc := range []string{"", IncludeAll} {
		opts, err := Resolve(t.Context(), admin, &Filter{View: ViewInstance, Include: inc})
		require.NoError(t, err, inc)
		assert.Nil(t, opts.SlithubCond, inc)
	}
	for _, inc := range []string{IncludeGit, IncludeWeb, IncludeNotGit} {
		opts, err := Resolve(t.Context(), admin, &Filter{View: ViewInstance, Include: inc})
		require.NoError(t, err, inc)
		sql, _, err := builder.ToSQL(opts.SlithubCond)
		require.NoError(t, err)
		assert.Contains(t, sql, "action", inc)
		assert.NotContains(t, sql, "LIKE", inc)
	}
	_, err := Resolve(t.Context(), admin, &Filter{View: ViewInstance, Include: "svn"})
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.ErrorContains(t, err, "rule include")
}
