// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package access // slithub: BR-GOV-02-008

import (
	"testing"

	perm_model "gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"

	"github.com/stretchr/testify/assert"
)

func TestSlithubIntersect(t *testing.T) {
	units := []*repo_model.RepoUnit{{Type: unit.TypeCode}, {Type: unit.TypeIssues}}
	a := &Permission{AccessMode: perm_model.AccessModeWrite}
	a.SetUnitsWithDefaultAccessMode(units, perm_model.AccessModeWrite)
	b := &Permission{AccessMode: perm_model.AccessModeRead}
	b.SetUnitsWithDefaultAccessMode(units, perm_model.AccessModeRead)
	b.unitsMode[unit.TypeIssues] = perm_model.AccessModeNone

	p := SlithubIntersect(a, b)
	assert.Equal(t, perm_model.AccessModeRead, p.AccessMode)
	assert.Equal(t, perm_model.AccessModeRead, p.UnitAccessMode(unit.TypeCode))
	assert.Equal(t, perm_model.AccessModeNone, p.UnitAccessMode(unit.TypeIssues))
	assert.False(t, p.CanWrite(unit.TypeCode))
	assert.Equal(t, p, SlithubIntersect(b, a))
}
