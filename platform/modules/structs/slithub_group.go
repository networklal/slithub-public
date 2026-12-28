// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: 0010

// SlithubGroup is a group of the group tree
type SlithubGroup struct {
	// organisation ID
	ID int64 `json:"id"`
	// internal owner name: sg-<id> for a subgroup, the name of a root group
	Name    string `json:"name"`
	Segment string `json:"segment"`
	// full path, e.g. g1/g2
	FullPath string `json:"full_path"`
	// 0 for a root group
	ParentID int64 `json:"parent_id"`
	Depth    int   `json:"depth"`
	// enum: public,limited,private
	Visibility string `json:"visibility"`
	HTMLURL    string `json:"html_url"`
}

// SlithubCreateSubgroupOption creates a subgroup
type SlithubCreateSubgroupOption struct {
	// MaxSize is the upstream width; registry entry groups.segment_max_length (Max 40) is the slithub source

	// required: true
	Name string `json:"name" binding:"Required;Username;MaxSize(40)"`
	// public, limited or private; absent takes the parent's
	Visibility string `json:"visibility"`
}

// SlithubMoveGroupOption moves or renames a subgroup; at least one field
type SlithubMoveGroupOption struct {
	// MaxSize is the upstream width; registry entry groups.segment_max_length (Max 40) is the slithub source

	// new segment
	Name string `json:"name" binding:"Username;MaxSize(40)"`
	// internal name of the new parent
	Parent string `json:"parent"`
	// make the subgroup a top-level group (queued, answers 202); excludes parent
	TopLevel bool `json:"top_level"`
}
