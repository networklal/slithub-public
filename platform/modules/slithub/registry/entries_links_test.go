// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompanyLinksCheck(t *testing.T) { // slithub: BR-PLANS-01-014
	urlOf := func(n int) string {
		return "https://long.example.com/" + strings.Repeat("a", n-len("https://long.example.com/"))
	}
	var twenty []string
	for i := range 20 {
		twenty = append(twenty, "L"+strconv.Itoa(i)+" http://l.example.com/?q=1#f")
	}
	for _, c := range []struct{ value, rule string }{
		{"Evil javascript:alert(1)", "link_url"},
		{"Evil data:text/html,x", "link_url"},
		{"Files ftp://files.example.com/", "link_url"},
		{"Rel //host.example.com/", "link_url"},
		{"Host https://:80/", "link_url"},
		{"Cred https://user:word@host.example.com/", "link_url"},
		{"Wiki", "link_url"},
		{"ftp://files.example.com/", "link_url"}, // bad URL and no name: the URL is checked first
		{"https://wiki.example.com/", "link_name"},
		{"Wi\tki https://wiki.example.com/", "link_name"},
		{"Wi\u202Eki https://wiki.example.com/", "link_name"},
		{"Wi\u2028ki https://wiki.example.com/", "link_name"},
		{"Long " + urlOf(513), "link_url"},
		{strings.Repeat("n", 51) + " https://wiki.example.com/", "link_name"},
		{strings.Join(append(append([]string{}, twenty...), "no url at all"), "\n"), "link_count"},
		{strings.Repeat("\n", 20000), "link_count"},
		{"Wiki" + strings.Repeat(" ", 20000) + "https://wiki.example.com/", "link_count"},
	} {
		err := checkCompanyLinks(c.value)
		require.Error(t, err, "%q", c.value)
		assert.Contains(t, err.Error(), "rule "+c.rule+":", "%q", c.value)
		assert.NotContains(t, err.Error(), "example.com", "no input in the error")
	}
	for _, v := range []string{"", "\n \n", strings.Repeat("é", 50) + " https://wiki.example.com/", "Long " + urlOf(512), strings.Join(twenty, "\n")} {
		assert.NoError(t, checkCompanyLinks(v), "%q", v)
	}
	largest := strings.Repeat("\U0001F600", 50) + " " + urlOf(512)
	assert.NoError(t, checkCompanyLinks(strings.Join(slices.Repeat([]string{largest}, 20), "\n")), "the largest allowed value")
	links, err := parseCompanyLinks("  Team wiki  https://wiki.example.com/?a=1&b=2 \r\n\nT http://t.example.com/")
	require.NoError(t, err)
	assert.Equal(t, []CompanyLink{{"Team wiki", "https://wiki.example.com/?a=1&b=2"}, {"T", "http://t.example.com/"}}, links)
	_, err = parseCompanyLinks("A http://a.example.com/\nbad")
	assert.ErrorContains(t, err, "line 2")
}

func TestCompanyLinksOwnLevel(t *testing.T) { // slithub: BR-PLANS-01-014
	t.Cleanup(func() { Replace(nil) })
	row := func(kind ScopeKind, id int64, name string) Value {
		return Value{ScopeKind: kind, ScopeID: id, Key: KeyLinksCompany, Value: name + " https://x.example.com/"}
	}
	Replace([]Value{row(ScopeInstance, 0, "i"), row(ScopeOrg, 3, "parent"), row(ScopeOrg, 4, "group"), row(ScopeRepo, 5, "repo")})
	for _, c := range []struct {
		kind string
		id   int64
		want string
	}{{"instance", 0, "i"}, {"org", 3, "parent"}, {"org", 4, "group"}, {"repo", 5, "repo"}, {"org", 6, ""}, {"repo", 6, ""}} {
		got := CompanyLinks(c.kind, c.id)
		if c.want == "" {
			assert.Empty(t, got, "%s %d", c.kind, c.id)
		} else if assert.Len(t, got, 1, "%s %d", c.kind, c.id) {
			assert.Equal(t, c.want, got[0].Name)
		}
	}
	// a subgroup resolves its own row only, whatever its parents hold
	assert.Equal(t, "", Resolve(KeyLinksCompany, Scope{Kind: ScopeOrg, ID: 6, OrgID: 6, Groups: []int64{3}}).Value)
}

func TestCompanyLinksEntry(t *testing.T) { // slithub: BR-PLANS-01-014
	e, ok := Lookup(KeyLinksCompany)
	require.True(t, ok)
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Copied)
	assert.False(t, e.Lockable)
	assert.False(t, e.AdminOnly)
	assert.Equal(t, "", e.Default())
}
