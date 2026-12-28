// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-02-051

// SlithubCompare is a ref comparison with the merge base of the two refs (BR-REPO-02-051)
// swagger:model
type SlithubCompare struct {
	Compare
	// MergeBase is the git merge base of the two refs; empty when the histories are unrelated
	MergeBase string `json:"merge_base"`
}

// SlithubContributor is one author of the default branch's history (BR-REPO-02-051); it never carries an e-mail address
type SlithubContributor struct {
	Name         string `json:"name"`
	Login        string `json:"login"`
	AvatarURL    string `json:"avatar_url"`
	HTMLURL      string `json:"html_url"`
	TotalCommits int64  `json:"total_commits"`
}

// SlithubChangelog is the release-notes Markdown generated for a range of refs (BR-REPO-02-051)
type SlithubChangelog struct {
	Notes string `json:"notes"`
}

// SlithubBlameRange is a run of lines whose last change is one commit (BR-REPO-02-052)
type SlithubBlameRange struct {
	StartLine    int    `json:"start_line"`
	Lines        int    `json:"lines"`
	SHA          string `json:"sha"`
	PreviousSHA  string `json:"previous_sha"`
	AuthorName   string `json:"author_name"`
	AuthorEmail  string `json:"author_email"`
	AuthoredDate string `json:"authored_date"`
	Message      string `json:"message"`
}

// SlithubBlame is the blame of a file at a commit (BR-REPO-02-052)
type SlithubBlame struct {
	Ref    string               `json:"ref"`
	Path   string               `json:"path"`
	Ranges []*SlithubBlameRange `json:"ranges"`
}

// SlithubCherryPickOptions are the options of a cherry-pick or revert call (BR-REPO-02-053): the contents API's common options
type SlithubCherryPickOptions struct {
	FileOptions
}

// SlithubCommitDiscussion is the code comments of one change request on one line of one file, made on a commit (BR-REPO-02-053)
type SlithubCommitDiscussion struct {
	Pull     int64                `json:"pull"`
	Path     string               `json:"path"`
	Line     int64                `json:"line"`
	Comments []*PullReviewComment `json:"comments"`
}
