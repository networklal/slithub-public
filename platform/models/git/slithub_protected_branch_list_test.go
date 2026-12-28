// slithub: BR-CR-07-001
// SPDX-License-Identifier: MIT

package git

import (
	"testing"

	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
)

func slithubRule(id, priority int64, name string, created int64) *ProtectedBranch {
	return &ProtectedBranch{ID: id, Priority: priority, RuleName: name, CreatedUnix: timeutil.TimeStamp(created)}
}

func TestSlithubExactBeforeWildcard(t *testing.T) {
	first := func(branch string, rules ...*ProtectedBranch) int64 {
		list := ProtectedBranchRules(rules)
		list.sort()
		if m := list.GetFirstMatched(branch); m != nil {
			return m.ID
		}
		return 0
	}
	// (i) the glob has the lower priority number, the exact name still decides
	assert.EqualValues(t, 2, first("release/v1", slithubRule(1, 1, "release/*", 10), slithubRule(2, 2, "release/v1", 20)))
	// (ii) exact first
	assert.EqualValues(t, 1, first("release/v1", slithubRule(1, 1, "release/v1", 10), slithubRule(2, 2, "release/*", 20)))
	// (iii) two globs: the first in the rule order decides, both orders
	assert.EqualValues(t, 1, first("a/x", slithubRule(1, 1, "a/*", 10), slithubRule(2, 2, "*/x", 20)))
	assert.EqualValues(t, 2, first("a/x", slithubRule(1, 2, "a/*", 10), slithubRule(2, 1, "*/x", 20)))
	// (iv) an exact rule that does not match and a glob that does
	assert.EqualValues(t, 2, first("release/v1", slithubRule(1, 1, "other", 10), slithubRule(2, 2, "release/*", 20)))
	// (v) exact name, case-insensitive
	assert.EqualValues(t, 2, first("release", slithubRule(1, 1, "rel*", 10), slithubRule(2, 2, "Release", 20)))
	// (vi) nothing matches
	assert.EqualValues(t, 0, first("zzz", slithubRule(1, 1, "rel*", 10), slithubRule(2, 2, "Release", 20)))
	// (vii) equal priority and creation second: the lower ID decides, from both input orders
	a, b := slithubRule(1, 0, "a/*", 10), slithubRule(2, 0, "*/x", 10)
	assert.EqualValues(t, 1, first("a/x", a, b))
	assert.EqualValues(t, 1, first("a/x", b, a))
}
