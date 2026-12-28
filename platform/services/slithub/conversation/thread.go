// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"context"
	"slices"

	issues_model "gitea.dev/models/issues"
	conversation_model "gitea.dev/models/slithub/conversation"
	user_model "gitea.dev/models/user"
)

// ThreadView is what the timeline shows below one top-level comment.
type ThreadView struct {
	Replies    []*issues_model.Comment
	Resolved   bool
	Resolver   *user_model.User
	CanResolve bool
	CanReply   bool
}

// CanResolveThread allows the thread's author and whoever may resolve on the object (D6, A-414 item 4).
func CanResolveThread(doer *user_model.User, root *issues_model.Comment, mayResolve bool) bool {
	return doer != nil && (doer.ID == root.PosterID || mayResolve)
}

// ResolveThread resolves or reopens the thread of root.
func ResolveThread(ctx context.Context, doer *user_model.User, root *issues_model.Comment, mayResolve, resolve bool) error {
	has, err := conversation_model.HasReply(ctx, root.ID)
	if err != nil {
		return err
	}
	if !has {
		return ErrNoReplies{}
	}
	if !CanResolveThread(doer, root, mayResolve) {
		return ErrResolveDenied{}
	}
	return conversation_model.SetResolved(ctx, root.ID, doer.ID, resolve)
}

// Arrange moves the replies below their root and orders the top level by sort; replies stay oldest first. A reply
// whose root is not in the list stays top-level, so a deleted root never hides its replies.
func Arrange(comments []*issues_model.Comment, threads []*conversation_model.Thread, sort string) (top []*issues_model.Comment, replies map[int64][]*issues_model.Comment) {
	listed := map[int64]bool{}
	for _, c := range comments {
		listed[c.ID] = c.Type == issues_model.CommentTypeComment
	}
	rootOf := map[int64]int64{}
	for _, t := range threads {
		if listed[t.RootID] {
			for _, id := range t.ReplyIDs {
				rootOf[id] = t.RootID
			}
		}
	}
	replies = map[int64][]*issues_model.Comment{}
	for _, c := range comments {
		if root, ok := rootOf[c.ID]; ok {
			replies[root] = append(replies[root], c)
		} else {
			top = append(top, c)
		}
	}
	if sort == SortNewest {
		slices.Reverse(top)
	}
	return top, replies
}
