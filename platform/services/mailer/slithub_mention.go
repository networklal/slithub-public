// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mailer // slithub: BR-COLLAB-02-001

import (
	"context"

	activities_model "gitea.dev/models/activities"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/container"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_conversation "gitea.dev/services/slithub/conversation"
)

// UpdateComment mails the users an edit newly mentions.
func (m *mailNotifier) UpdateComment(ctx context.Context, doer *user_model.User, c *issues_model.Comment, oldContent string) {
	if setting.MailService == nil {
		return
	}
	added, err := slithub_conversation.MentionEdit(ctx, doer, c, oldContent)
	if err != nil {
		log.Error("MentionEdit: %v", err)
		return
	}
	if len(added) == 0 {
		return
	}
	action := activities_model.ActionCommentIssue
	if c.Issue.IsPull {
		action = activities_model.ActionCommentPull
		if err := c.Issue.LoadPullRequest(ctx); err != nil {
			log.Error("LoadPullRequest: %v", err)
			return
		}
	}
	// muting the repository outranks a mention, as for a new comment (mailIssueCommentToParticipants)
	visited := container.SetOf(doer.ID)
	ignorers, err := repo_model.GetRepoIgnorersIDs(ctx, c.Issue.RepoID)
	if err != nil {
		log.Error("GetRepoIgnorersIDs: %v", err)
		return
	}
	visited.AddMultiple(ignorers...)
	if err := mailIssueCommentBatch(ctx, &mailComment{
		Issue:      c.Issue,
		Doer:       doer,
		ActionType: action,
		Content:    c.Content,
		Comment:    c,
	}, added, visited, true, nil); err != nil {
		log.Error("mailIssueCommentBatch: %v", err)
	}
}
