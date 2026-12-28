// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mailer // slithub: BR-COLLAB-02-001

import (
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlithubMentionOnEdit(t *testing.T) {
	doer, _, _, comment := prepareMailerTest(t)
	comment.Type = issues_model.CommentTypeComment
	defer mockMailTemplates("mail/repo/issue/comment", subjectTpl, bodyTpl)()
	var sent []string
	defer test.MockVariableValue(&SendAsync, func(msgs ...*sender_service.Message) {
		for _, msg := range msgs {
			sent = append(sent, msg.To)
		}
	})()

	comment.Content = "hello @user4"
	NewNotifier().UpdateComment(t.Context(), doer, comment, "hello")
	assert.Len(t, sent, 1)

	sent = nil
	NewNotifier().UpdateComment(t.Context(), doer, comment, "@user4 hello")
	assert.Empty(t, sent, "already mentioned")

	_, err := db.GetEngine(t.Context()).Where("user_id = ? AND repo_id = ?", 4, comment.Issue.RepoID).
		Cols("mode").Update(&repo_model.Watch{Mode: repo_model.WatchModeDont})
	require.NoError(t, err)
	NewNotifier().UpdateComment(t.Context(), doer, comment, "hello")
	assert.Empty(t, sent, "muted repository")

	defer test.MockVariableValue(&setting.MailService, nil)()
	NewNotifier().UpdateComment(t.Context(), doer, comment, "hello")
	assert.Empty(t, sent, "no mail service")
}

// TestMentionEditMessageID (BR-COLLAB-02-001): each edit that adds a mention sends a mail with its own Message-ID.
func TestMentionEditMessageID(t *testing.T) {
	doer, _, _, comment := prepareMailerTest(t)
	comment.Type = issues_model.CommentTypeComment
	defer mockMailTemplates("mail/repo/issue/comment", subjectTpl, bodyTpl)()
	var ids, replyTo []string
	defer test.MockVariableValue(&SendAsync, func(msgs ...*sender_service.Message) {
		for _, msg := range msgs {
			m := msg.ToMessage()
			ids = append(ids, m.GetGenHeader("Message-ID")[0])
			replyTo = append(replyTo, m.GetGenHeader("In-Reply-To")[0])
		}
	})()
	unedited := generateMessageIDForIssue(comment.Issue, comment, activities_model.ActionCommentIssue)

	comment.Content, comment.ContentVersion = "hello @user4", 1
	NewNotifier().UpdateComment(t.Context(), doer, comment, "hello")
	comment.Content, comment.ContentVersion = "hello @user5", 2
	NewNotifier().UpdateComment(t.Context(), doer, comment, "hello")

	require.Len(t, ids, 2)
	assert.NotEqual(t, ids[0], ids[1])
	assert.NotContains(t, ids, unedited)
	assert.Equal(t, replyTo[0], replyTo[1])
}
