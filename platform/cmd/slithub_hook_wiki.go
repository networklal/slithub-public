// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-COLLAB-05-012

import "strings" // slithub: BR-COLLAB-05-012

// slithubPreReceiveRepoName returns the repository name the pre-receive API resolves. A wiki push carries "<repo>.wiki" (HTTP and web/API wiki saves), but RepoAssignment looks up the code repository. // slithub: BR-COLLAB-05-012
func slithubPreReceiveRepoName(repoName string, isWiki bool) string { // slithub: BR-COLLAB-05-012
	if isWiki { // slithub: BR-COLLAB-05-012
		return strings.TrimSuffix(repoName, ".wiki") // slithub: BR-COLLAB-05-012
	} // slithub: BR-COLLAB-05-012
	return repoName // slithub: BR-COLLAB-05-012
} // slithub: BR-COLLAB-05-012
