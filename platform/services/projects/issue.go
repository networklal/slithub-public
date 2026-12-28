// Copyright 2024 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package project

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	project_model "gitea.dev/models/project"
	"gitea.dev/models/slithub/grouprole"                               // slithub: BR-GOV-02-008
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion" // slithub: BR-IAM-04-001
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"      // slithub: BR-IAM-04-001
	"gitea.dev/modules/cachegroup" // slithub: BR-IAM-04-001
	"gitea.dev/modules/optional"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// ErrIssueNotInProject unwraps as ErrUnprocessableContent, not ErrNotExist: ctx.ServerError
// diverts ErrNotExist to a 404, which would hide this from the web caller's logs.
var ErrIssueNotInProject = util.ErrorWrap(util.ErrUnprocessableContent, "all issues have to be added to a project first")

// AddIssueToColumn assigns the issue to the column's project if needed, then places it in
// the column. One transaction, so a failure cannot strand it in the default column.
func AddIssueToColumn(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, column *project_model.Column) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		projectIDs, err := issue.ProjectIDs(ctx)
		if err != nil {
			return err
		}
		if !slices.Contains(projectIDs, column.ProjectID) {
			// lands in the default column, the move below puts it in the requested one
			if err := issues_model.IssueAssignOrRemoveProject(ctx, issue, doer, append(projectIDs, column.ProjectID)); err != nil {
				return err
			}
		}
		return MoveIssueToColumn(ctx, doer, issue, column, optional.None[int64]())
	})
}

// MoveIssueToColumn places an issue already in the project into a column, appending it
// when sorting is absent.
func MoveIssueToColumn(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, column *project_model.Column, sorting optional.Option[int64]) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		position := sorting.Value()
		if !sorting.Has() {
			next, err := project_model.GetColumnIssueNextSorting(ctx, column)
			if err != nil {
				return err
			}
			position = next
		}
		return MoveIssuesOnProjectColumn(ctx, doer, column, map[int64]int64{position: issue.ID})
	})
}

// RemoveIssueFromColumn detaches the issue from the column's project, reporting a
// not-exist error when it is not in that column.
func RemoveIssueFromColumn(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, column *project_model.Column) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		exists, err := project_model.IsIssueInColumn(ctx, issue.ID, column)
		if err != nil {
			return err
		}
		if !exists {
			return util.NewNotExistErrorf("issue %d is not in column %d", issue.ID, column.ID)
		}
		projectIDs, err := issue.ProjectIDs(ctx)
		if err != nil {
			return err
		}
		remaining := util.SliceRemoveAll(projectIDs, column.ProjectID)
		return issues_model.IssueAssignOrRemoveProject(ctx, issue, doer, remaining)
	})
}

// MoveIssuesOnProjectColumn moves or keeps issues in a column and sorts them inside that column
func MoveIssuesOnProjectColumn(ctx context.Context, doer *user_model.User, column *project_model.Column, sortedIssueIDs map[int64]int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		issueIDs := make([]int64, 0, len(sortedIssueIDs))
		for _, issueID := range sortedIssueIDs {
			issueIDs = append(issueIDs, issueID)
		}
		count, err := db.GetEngine(ctx).
			Where("project_id=?", column.ProjectID).
			In("issue_id", issueIDs).
			Count(new(project_model.ProjectIssue))
		if err != nil {
			return err
		}
		if int(count) != len(sortedIssueIDs) {
			return ErrIssueNotInProject
		}

		issues, err := issues_model.GetIssuesByIDs(ctx, issueIDs)
		if err != nil {
			return err
		}
		if _, err := issues.LoadRepositories(ctx); err != nil {
			return err
		}

		project, err := project_model.GetProjectByID(ctx, column.ProjectID)
		if err != nil {
			return err
		}

		issuesMap := make(map[int64]*issues_model.Issue, len(issues))
		for _, issue := range issues {
			issuesMap[issue.ID] = issue
		}

		for sorting, issueID := range sortedIssueIDs {
			curIssue := issuesMap[issueID]
			if curIssue == nil {
				continue
			}

			projectColumnMap, err := curIssue.ProjectColumnMap(ctx)
			if err != nil {
				return err
			}

			projectColumnID := projectColumnMap[column.ProjectID]

			if projectColumnID != column.ID {
				// add timeline to issue
				if _, err := issues_model.CreateComment(ctx, &issues_model.CreateCommentOptions{
					Type:               issues_model.CommentTypeProjectColumn,
					Doer:               doer,
					Repo:               curIssue.Repo,
					Issue:              curIssue,
					ProjectID:          column.ProjectID,
					ProjectTitle:       project.Title,
					ProjectColumnID:    column.ID,
					ProjectColumnTitle: column.Title,
				}); err != nil {
					return err
				}
			}

			// Update the column and sorting for this specific issue in this specific project.
			// IMPORTANT: The WHERE clause must include both issue_id AND project_id to ensure
			// that moving an issue's column in one project doesn't affect its column in other
			// projects when the issue is assigned to multiple projects.
			_, err = db.Exec(ctx, "UPDATE `project_issue` SET project_board_id=?, sorting=? WHERE issue_id=? AND project_id=?",
				column.ID, sorting, issueID, column.ProjectID)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func LoadIssuesAssigneesForProject(ctx context.Context, projectID int64) (users []*user_model.User, _ error) {
	sub := builder.Select("distinct issue_assignees.assignee_id").
		From("project_issue").Join("INNER", "issue_assignees", "project_issue.issue_id=issue_assignees.issue_id").
		Where(builder.Eq{"project_issue.project_id": projectID})
	err := db.GetEngine(ctx).Table("`user`").Where(builder.In("id", sub)).Find(&users)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(users, func(a, b *user_model.User) int { return strings.Compare(a.Name, b.Name) })
	return users, nil
}

// LoadIssuesFromProject load issues assigned to each project column inside the given project
func LoadIssuesFromProject(ctx context.Context, project *project_model.Project, opts *issues_model.IssuesOptions) (results map[int64]issues_model.IssueList, _ error) {
	issueList, err := issues_model.Issues(ctx, opts.Copy(func(o *issues_model.IssuesOptions) {
		o.ProjectIDs = []int64{project.ID}
		o.SortType = "project-column-sorting"
	}))
	if err != nil {
		return nil, err
	}
	if len(issueList) == 0 {
		// if no issue, return directly, then no need to create a default column for an empty project
		return results, nil
	}
	if err := issueList.LoadComments(ctx); err != nil {
		return nil, err
	}

	defaultColumn, err := project.MustDefaultColumn(ctx)
	if err != nil {
		return nil, err
	}

	issueColumnMap, err := issues_model.LoadProjectIssueColumnMap(ctx, project.ID, defaultColumn.ID)
	if err != nil {
		return nil, err
	}

	results = make(map[int64]issues_model.IssueList)
	for _, issue := range issueList {
		projectColumnID, ok := issueColumnMap[issue.ID]
		if !ok {
			continue
		}
		if _, ok := results[projectColumnID]; !ok {
			results[projectColumnID] = make(issues_model.IssueList, 0)
		}
		results[projectColumnID] = append(results[projectColumnID], issue)
	}
	return results, nil
}

// LoadLinkedPullRequests returns, per issue, the pull requests referencing it that the doer can read
func LoadLinkedPullRequests(ctx context.Context, issuesMap map[int64]issues_model.IssueList, doer *user_model.User) (map[int64][]*issues_model.Issue, error) {
	linkedPrsMap := make(map[int64][]*issues_model.Issue)
	canReadPulls := make(map[int64]bool)
	for _, issuesList := range issuesMap {
		for _, issue := range issuesList {
			var referencedIDs []int64
			for _, comment := range issue.Comments {
				if comment.RefIssueID != 0 && comment.RefIsPull {
					referencedIDs = append(referencedIDs, comment.RefIssueID)
				}
			}
			if len(referencedIDs) == 0 {
				continue
			}

			linkedPrs, err := issues_model.Issues(ctx, &issues_model.IssuesOptions{
				IssueIDs: referencedIDs,
				IsPull:   optional.Some(true),
			})
			if err != nil {
				return nil, err
			}
			for _, pr := range linkedPrs {
				canRead, ok := canReadPulls[pr.RepoID]
				if !ok {
					perm, err := access_model.GetDoerRepoPermission(ctx, pr.Repo, doer)
					if err != nil {
						return nil, err
					}
					canRead = perm.CanReadIssuesOrPulls(true)
					canReadPulls[pr.RepoID] = canRead
				}
				if canRead {
					linkedPrsMap[issue.ID] = append(linkedPrsMap[issue.ID], pr)
				}
			}
		}
	}
	return linkedPrsMap, nil
}

// ScopeToReadable narrows opts to the items of a board that doer may read. A repository board asks the permission of // slithub: BR-IAM-04-001
// its one repository, as the issue and change request pages of that repository do; an owner board asks the list condition. // slithub: BR-IAM-04-001
func ScopeToReadable(ctx context.Context, project *project_model.Project, doer *user_model.User, opts *issues_model.IssuesOptions) error { // slithub: BR-IAM-04-001
	if project.OwnerID != 0 { // slithub: BR-IAM-04-001
		if err := project.LoadOwner(ctx); err != nil { // slithub: BR-IAM-04-001
			return err // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		opts.Owner, opts.Doer = project.Owner, doer // slithub: BR-IAM-04-001
		if doer == nil {                            // slithub: BR-IAM-04-001
			opts.AllPublic = true                                                         // slithub: BR-IAM-04-001
			opts.SlithubCond = slithub_repodeletion_model.NotPendingCond("issue.repo_id") // slithub: BR-IAM-04-001
			return nil                                                                    // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		var err error                                                             // slithub: BR-GOV-02-008
		opts.SlithubActing, err = grouprole.Acting(ctx, project.OwnerID, doer.ID) // slithub: BR-GOV-02-008
		return err                                                                // slithub: BR-GOV-02-008
	} // slithub: BR-IAM-04-001
	if err := project.LoadRepo(ctx); err != nil { // slithub: BR-IAM-04-001
		return err // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	perm, err := cache.GetWithContextCache(ctx, cachegroup.RepoUserPermission, access_model.RepoUserPermissionCacheKey(project.RepoID, doer), // slithub: BR-IAM-04-001
		func(ctx context.Context, _ string) (access_model.Permission, error) { // slithub: BR-IAM-04-001
			return access_model.GetDoerRepoPermission(ctx, project.Repo, doer) // slithub: BR-IAM-04-001
		}, // slithub: BR-IAM-04-001
	) // slithub: BR-IAM-04-001
	if err != nil { // slithub: BR-IAM-04-001
		return err // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	opts.RepoIDs = []int64{project.RepoID}                                             // slithub: BR-IAM-04-001
	issues, pulls := perm.CanReadIssuesOrPulls(false), perm.CanReadIssuesOrPulls(true) // slithub: BR-IAM-04-001
	switch {                                                                           // slithub: BR-IAM-04-001
	case !issues && !pulls: // slithub: BR-IAM-04-001
		opts.RepoIDs = []int64{0} // an empty list would mean every repository // slithub: BR-IAM-04-001
	case !issues || !pulls: // slithub: BR-IAM-04-001
		opts.IsPull = optional.Some(pulls) // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	return nil // slithub: BR-IAM-04-001
} // slithub: BR-IAM-04-001

func LoadIssueNumbersForProjects(ctx context.Context, projects []*project_model.Project, doer *user_model.User) error {
	for _, project := range projects {
		if err := LoadIssueNumbersForProject(ctx, project, doer); err != nil {
			return err
		}
	}
	return nil
}

func LoadIssueNumbersForProject(ctx context.Context, project *project_model.Project, doer *user_model.User) error {
	opts := issues_model.IssuesOptions{ProjectIDs: []int64{project.ID}} // slithub: BR-IAM-04-001
	if err := ScopeToReadable(ctx, project, doer, &opts); err != nil {  // slithub: BR-IAM-04-001
		return err // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001

	var err error
	project.NumOpenIssues, err = issues_model.CountIssues(ctx, opts.Copy(func(o *issues_model.IssuesOptions) {
		o.IsClosed = optional.Some(false)
	}))
	if err != nil {
		return err
	}

	project.NumClosedIssues, err = issues_model.CountIssues(ctx, opts.Copy(func(o *issues_model.IssuesOptions) {
		o.IsClosed = optional.Some(true)
	}))
	if err != nil {
		return err
	}

	project.NumIssues = project.NumClosedIssues + project.NumOpenIssues

	return nil
}
