// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-04-027

// SlithubTeamParentOption sets the parent team; confirm false only previews the access change (BR-IAM-04-028)
type SlithubTeamParentOption struct {
	// 0 removes the parent
	ParentID int64 `json:"parent_id"`
	Confirm  bool  `json:"confirm"`
}

// SlithubTeamParent is the parent and the child teams of a team
type SlithubTeamParent struct {
	TeamID   int64   `json:"team_id"`
	ParentID int64   `json:"parent_id"`
	ChildIDs []int64 `json:"child_ids"`
}

// SlithubRepoAccessChange is the team's effective mode on one repository before and after a parent change
type SlithubRepoAccessChange struct {
	// "*" is every repository of the organisation
	Repo   string `json:"repo"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// SlithubTeamAccessChange is the preview or the result of a parent change
type SlithubTeamAccessChange struct {
	TeamID         int64                      `json:"team_id"`
	ParentIDBefore int64                      `json:"parent_id_before"`
	ParentIDAfter  int64                      `json:"parent_id_after"`
	Members        int64                      `json:"members"`
	Applied        bool                       `json:"applied"`
	Changes        []*SlithubRepoAccessChange `json:"changes"`
}

// SlithubPromoteOwnersOption lists the members to promote to owner (BR-IAM-04-006)
type SlithubPromoteOwnersOption struct {
	Usernames []string `json:"usernames" binding:"Required"`
}

// SlithubAllRepoRoleOption sets a user's role on every repository of the organisation (BR-IAM-04-005)
type SlithubAllRepoRoleOption struct {
	// enum: read,write,admin
	Permission string `json:"permission" binding:"Required;In(read,write,admin)"`
}

// SlithubAllRepoRole is a user's role on every repository of the organisation
type SlithubAllRepoRole struct {
	User       *User  `json:"user"`
	Permission string `json:"permission"`
}

// SlithubAccessSource is one source of a user's repository access
type SlithubAccessSource struct {
	// enum: direct,team,parent_team,org_base,all_repo_role,owner,group,role,share
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// SlithubAccessEntry is one user of a repository's access list (BR-IAM-04-008)
type SlithubAccessEntry struct {
	User       *User                  `json:"user"`
	Permission string                 `json:"permission"`
	Sources    []*SlithubAccessSource `json:"sources"`
}
