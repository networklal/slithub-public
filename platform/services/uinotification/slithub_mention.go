// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package uinotification // slithub: BR-COLLAB-02-001

import (
	"context"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	slithub_conversation "gitea.dev/services/slithub/conversation"
)

// UpdateComment notifies the users an edit newly mentions.
func (ns *notificationService) UpdateComment(ctx context.Context, doer *user_model.User, c *issues_model.Comment, oldContent string) {
	added, err := slithub_conversation.MentionEdit(ctx, doer, c, oldContent)
	if err != nil {
		log.Error("MentionEdit: %v", err)
		return
	}
	if len(added) == 0 {
		return
	}
	if err := issues_model.UpdateIssueMentions(ctx, c.IssueID, added); err != nil {
		log.Error("UpdateIssueMentions: %v", err)
	}
	for _, u := range added {
		_ = ns.issueQueue.Push(issueNotificationOpts{
			IssueID:              c.IssueID,
			CommentID:            c.ID,
			NotificationAuthorID: doer.ID,
			ReceiverID:           u.ID,
		})
	}
}
