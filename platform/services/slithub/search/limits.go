// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import "time"

// Internal robustness bounds no operator sets (A-50, R9, SEC-05). Variables so that a test can lower them.
var (
	maxCommitRepos    = 20    // repositories of one instance or group commit search
	maxCommitScan     = 5000  // commits read per repository on the results view
	maxCommitResults  = 100   // commits one search returns
	maxGrepResults    = 50    // files or wiki pages of one git grep
	maxLanguages      = 10    // languages in the sidebar
	maxSnippet        = 200   // characters of a shown line
	maxItemLines      = 10    // matching lines shown for one file or wiki page
	maxThreads        = 10000 // discussion threads one search counts and pages
	commitScanTimeout = 30 * time.Second
)

// MaxQueryChars is the longest query text that runs.
const MaxQueryChars = 500
