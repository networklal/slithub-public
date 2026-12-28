// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org_test

import (
	"testing"

	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/web"
	"gitea.dev/routers/web/org"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
)

// TestSettingsRefusedEmailKeepsDefaultBranch (BR-REPO-03-011): the page rendered after a refused group e-mail
// still fills the default branch field.
func TestSettingsRefusedEmailKeepsDefaultBranch(t *testing.T) {
	unittest.PrepareTestEnv(t)
	c, _ := contexttest.MockContext(t, "org/org3/settings")
	contexttest.LoadUser(t, c, 2)
	c.Org = &context.Organization{Organization: unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})}
	email := "not-an-email"
	web.SetForm(c, &forms.UpdateOrgSettingForm{Email: &email})
	org.SettingsPost(c)

	assert.Equal(t, true, c.Data["Err_Email"])
	assert.Contains(t, c.Data, "SlithubDefaultBranch")
	assert.Contains(t, c.Data, "SlithubDefaultBranchFallback")
}
