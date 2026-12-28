// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package entitlement

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// catalogSize is the number of entries of contract S23 section 3 plus the fourteen of contract X10a section 3 and the
// five of contract X11a section 3 and the one of contract S28 section 4.4 and the one of contract S31 section 5 and the
// one of contract S34 and the one of contract S33 section 5 and the one of contract S36 section 5 and the one of contract S38 section 5 and the one of contract S37 section 5 (X12-43); contract S39 adds none (its two rows map to existing keys).
// S47 amendment r8 adds the S48 operations documentation entry.
const catalogSize = 79 // slithub: BR-PLANS-01-014 adds instance.company_links, contract W18-COLLAB03b D12 user.snippets

func TestCatalogCoversRepoUnits(t *testing.T) {
	keys := map[string]bool{}
	for _, e := range catalog {
		keys[e.Key] = true
	}
	for _, ut := range unit.AllRepoUnitTypes {
		assert.True(t, keys[unit.Units[ut].NameKey], "unit %s has no catalog entry", unit.Units[ut].NameKey)
	}
}

func TestCatalogShape(t *testing.T) {
	require.Len(t, catalog, catalogSize)
	keyRe := regexp.MustCompile(`^[a-z0-9]+\.[a-z0-9_]+$`)
	banned := []string{"plan", "tier", "licence", "license", "edition", "price", "seat"}
	seen := map[string]bool{}
	for _, e := range catalog {
		assert.False(t, seen[e.Key], "duplicate key %s", e.Key)
		seen[e.Key] = true
		assert.Regexp(t, keyRe, e.Key)
		assert.NotEmpty(t, e.Title, e.Key)
		assert.NotEmpty(t, e.Description, e.Key)
		for _, w := range banned {
			assert.NotContains(t, strings.ToLower(e.Description), w, e.Key)
		}
		assert.Contains(t, []string{LifecycleGA, LifecyclePreview}, e.Lifecycle, e.Key)
		assert.Equal(t, StateEnabled, e.State, e.Key)
	}
	assert.True(t, seen["admin.operations_docs"], "operations documentation has a catalog entry")
	tagRe := regexp.MustCompile(`(?i)plan|tier|licen[cs]e|edition`)
	rt := reflect.TypeFor[structs.SlithubFeature]()
	for i := range rt.NumField() {
		assert.NotRegexp(t, tagRe, rt.Field(i).Tag.Get("json"))
	}
}

func TestListNilDoer(t *testing.T) {
	_, err := List(nil)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestListCopies(t *testing.T) {
	doer := &user_model.User{ID: 1}
	a, err := List(doer)
	require.NoError(t, err)
	require.Len(t, a, catalogSize)
	a[0].State = "disabled"
	a[0].Key = "x.y"
	b, err := List(doer)
	require.NoError(t, err)
	assert.Equal(t, "repo.code", b[0].Key)
	assert.Equal(t, StateEnabled, b[0].State)
}
