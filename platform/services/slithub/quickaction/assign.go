// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package quickaction reads the /assign command of a change request comment (BR-CR-01-011, W18-CR01b D4).
package quickaction

import (
	"context"
	"strings"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// Bounds of one comment (SEC-05, A-50: no operator sets them).
const (
	maxAssignNames  = 20 // logins per command line
	maxCommandLines = 10 // command lines per comment
)

// ParseAssign returns the logins of the command lines of content, in order and once each. A command line starts,
// after blanks, with "/assign" followed by @logins; fenced code blocks and quoted lines are not read.
func ParseAssign(content string) []string {
	var names []string
	seen := map[string]bool{}
	fence, lines := "", 0
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if fence != "" {
			// a fence closes with at least as many of its own marks and nothing else
			if strings.HasPrefix(line, fence) && strings.Trim(line, fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			rest := strings.TrimLeft(line, line[:1])
			// a backtick in the rest of a backtick line makes it inline code, not a fence
			if line[0] != '`' || !strings.Contains(rest, "`") {
				fence = line[:len(line)-len(rest)]
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "/assign" || !strings.HasPrefix(fields[1], "@") {
			continue
		}
		if lines++; lines > maxCommandLines {
			break
		}
		for i, f := range fields[1:] {
			name, ok := strings.CutPrefix(f, "@")
			if !ok || i == maxAssignNames {
				break
			}
			if key := strings.ToLower(name); name != "" && !seen[key] {
				seen[key] = true
				names = append(names, name)
			}
		}
	}
	return names
}

// Assignees returns the IDs of the named users the doer may assign to the change request: nil when issue is not one
// or the doer has no write access to change requests. Unknown, unassignable and blocking users are skipped.
func Assignees(ctx context.Context, repo *repo_model.Repository, issue *issues_model.Issue, doer *user_model.User, names []string) ([]int64, error) {
	if !issue.IsPull {
		return nil, nil
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return nil, err
	}
	if !perm.CanWriteIssuesOrPulls(true) {
		return nil, nil
	}
	var ids []int64
	for _, name := range names {
		u, err := user_model.GetUserByName(ctx, name)
		if user_model.IsErrUserNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if u.IsOrganization() {
			continue
		}
		ok, err := access_model.CanBeAssigned(ctx, u, repo)
		if err != nil {
			log.Error("CanBeAssigned [user_id: %d, repo_id: %d]: %v", u.ID, repo.ID, err)
			continue
		}
		if ok && !user_model.IsUserBlockedBy(ctx, doer, u.ID) {
			ids = append(ids, u.ID)
		}
	}
	return ids, nil
}
