// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitgrep // slithub: BR-SEARCH-01-003

// Pathspecs is the path filter of this package's search, for a caller that needs the raw lines. // slithub: BR-SEARCH-01-003
func Pathspecs() []string { return indexSettingToGitGrepPathspecList() }
