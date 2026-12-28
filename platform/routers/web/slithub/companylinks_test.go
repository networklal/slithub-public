// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"slices"
	"testing"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompanyLinksText(t *testing.T) { // slithub: BR-PLANS-01-014
	rows, bad, ok := companyLinkPairs([]string{" Team wiki ", "", "T"}, []string{"https://a.example.com/ ", "  ", "https://t.example.com/"})
	assert.True(t, ok)
	assert.Zero(t, bad)
	assert.Equal(t, "Team wiki https://a.example.com/\nT https://t.example.com/", companyLinksText(rows))

	_, _, ok = companyLinkPairs(nil, nil)
	assert.False(t, ok, "no field")
	_, _, ok = companyLinkPairs([]string{"a"}, nil)
	assert.False(t, ok, "unequal counts")
	_, _, ok = companyLinkPairs(slices.Repeat([]string{""}, 21), slices.Repeat([]string{""}, 21))
	assert.False(t, ok, "21 pairs")
	for name, row := range map[string][2]string{
		"space in URL":       {"a", "https://a.example.com/ x"},
		"URL only as a name": {"Wiki https://a.example.com/", ""},
		"break in name":      {"a\nb", "https://a.example.com/"},
		"break in URL":       {"a", "https://a.example.com/\rx"},
	} {
		// the empty first row is dropped, so the bad row is the second kept one
		kept, bad, ok := companyLinkPairs([]string{"", "ok", row[0]}, []string{"", "https://ok.example.com/", row[1]})
		assert.True(t, ok, name)
		assert.Equal(t, 2, bad, name)
		assert.Len(t, kept, 2, name)
	}
}

func TestCompanyLinksPartial(t *testing.T) { // slithub: BR-PLANS-01-014
	links := []registry.CompanyLink{{Name: "<img src=x>", URL: "https://a.example.com/?a=1&b=2"}}
	signed := func() *user_model.User { return &user_model.User{ID: 2, IsActive: true} }
	blocked, mustChange, inactive := signed(), signed(), signed()
	blocked.ProhibitLogin, mustChange.MustChangePassword, inactive.IsActive = true, true, false
	for _, c := range []struct {
		name    string
		user    *user_model.User
		allowed any // SlithubLinksAllowed, set after authentication
		links   []registry.CompanyLink
		shown   bool
	}{
		{"signed in", signed(), true, links, true},
		{"anonymous", nil, true, links, false},
		{"job token", user_model.NewActionsUserWithTaskID(47), true, links, false},
		{"inactive", inactive, true, links, false},
		{"blocked", blocked, true, links, false},
		{"must change password", mustChange, true, links, false},
		{"second factor pending", signed(), false, links, false},
		{"flag never set", signed(), nil, links, false},
		{"no link", signed(), true, nil, false},
	} {
		ctx, _ := contexttest.MockContext(t, "/", contexttest.MockContextOption{Render: templates.PageRenderer()})
		ctx.Data["IsSigned"] = c.user != nil
		if c.user != nil {
			ctx.Data["SignedUser"] = c.user
		}
		if c.allowed != nil {
			ctx.Data["SlithubLinksAllowed"] = c.allowed
		}
		out, err := ctx.RenderToHTML("slithub/company_links", map[string]any{"Links": c.links, "Label": "slithub.company_links.instance"})
		require.NoError(t, err, c.name)
		if !c.shown {
			assert.NotContains(t, string(out), "<nav", c.name)
			assert.NotContains(t, string(out), "example.com", c.name)
			continue
		}
		assert.Contains(t, string(out), `href="https://a.example.com/?a=1&amp;b=2"`, c.name)
		assert.Contains(t, string(out), `rel="noopener noreferrer"`, c.name)
		assert.Contains(t, string(out), "&lt;img src=x&gt;</a>", c.name)
	}
}
