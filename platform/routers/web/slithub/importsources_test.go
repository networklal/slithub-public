// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/url"
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
)

func TestChangedSourceValues(t *testing.T) {
	current, form := map[string]bool{}, url.Values{}
	for _, key := range registry.ImportSources {
		current[key] = true
		form.Set("source_"+key, "on")
	}
	assert.Empty(t, changedSourceValues(form, current))
	form.Del("source_github")
	assert.Equal(t, map[string]any{"import.github_enabled": false}, changedSourceValues(form, current))
}
