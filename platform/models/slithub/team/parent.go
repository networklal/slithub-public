// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// TeamParent links a team to its parent team of the same organisation (BR-IAM-04-028); no row = no parent.
type TeamParent struct {
	TeamID      int64              `xorm:"pk"`
	ParentID    int64              `xorm:"INDEX NOT NULL"`
	OrgID       int64              `xorm:"INDEX NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"updated"`
}

func (TeamParent) TableName() string { return "slithub_team_parent" }

// OrgParents maps each team of the organisation that has a parent to that parent (one query).
func OrgParents(ctx context.Context, orgID int64) (map[int64]int64, error) {
	rows := make([]*TeamParent, 0)
	if err := db.GetEngine(ctx).Where("org_id = ?", orgID).Find(&rows); err != nil {
		return nil, err
	}
	m := make(map[int64]int64, len(rows))
	for _, r := range rows {
		m[r.TeamID] = r.ParentID
	}
	return m, nil
}

// Ancestors walks the parent links up from teamID (teamID excluded), stopping at a repeat.
func Ancestors(parents map[int64]int64, teamID int64) []int64 {
	var out []int64
	seen := map[int64]bool{teamID: true}
	for p := parents[teamID]; p != 0 && !seen[p]; p = parents[p] {
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// Descendants lists every team below teamID.
func Descendants(parents map[int64]int64, teamID int64) []int64 {
	var out []int64
	for child := range parents {
		for _, a := range Ancestors(parents, child) {
			if a == teamID {
				out = append(out, child)
				break
			}
		}
	}
	return out
}

// WouldCycle reports whether making parentID the parent of teamID creates a cycle: parentID is teamID or below it.
func WouldCycle(parents map[int64]int64, teamID, parentID int64) bool {
	if parentID == 0 {
		return false
	}
	if parentID == teamID {
		return true
	}
	for _, a := range Ancestors(parents, parentID) {
		if a == teamID {
			return true
		}
	}
	return false
}

// SetParent stores the parent of teamID; 0 deletes the link.
func SetParent(ctx context.Context, teamID, orgID, parentID int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("team_id = ?", teamID).Delete(new(TeamParent)); err != nil {
		return err
	}
	if parentID == 0 {
		return nil
	}
	return db.Insert(ctx, &TeamParent{TeamID: teamID, ParentID: parentID, OrgID: orgID})
}
