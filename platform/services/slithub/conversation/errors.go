// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package conversation holds the rules of comments and threads (contract W18-COLLAB02). It imports models and
// modules only: services/issue, services/pull and the notifiers import it.
package conversation // slithub: BR-COLLAB-02-001

import (
	"fmt"
	"net/http"

	"gitea.dev/modules/util"
)

// The refusals below are limit.Refusal values, so REST and web answer their status and text unchanged (D10).

// ErrReplyWindowClosed refuses a reply to a thread older than the reply window.
type ErrReplyWindowClosed struct{}

func (ErrReplyWindowClosed) Error() string             { return "This thread no longer accepts replies." }
func (ErrReplyWindowClosed) RefusalStatus() int        { return http.StatusForbidden }
func (ErrReplyWindowClosed) RetryAfterSeconds() string { return "" }

// ErrCommentLimit refuses a comment on a full issue or change request.
type ErrCommentLimit struct{ Max int64 }

func (e ErrCommentLimit) Error() string {
	return fmt.Sprintf("This issue or change request has reached its limit of %d comments.", e.Max)
}
func (ErrCommentLimit) RefusalStatus() int        { return http.StatusUnprocessableEntity }
func (ErrCommentLimit) RetryAfterSeconds() string { return "" }

// ErrReplyReviewNotExist refuses a reply that names a missing, foreign or another user's pending review; one text,
// so nobody learns of a pending review.
type ErrReplyReviewNotExist struct{}

func (ErrReplyReviewNotExist) Error() string             { return "The review to reply to does not exist." }
func (ErrReplyReviewNotExist) RefusalStatus() int        { return http.StatusNotFound }
func (ErrReplyReviewNotExist) RetryAfterSeconds() string { return "" }
func (ErrReplyReviewNotExist) Unwrap() error             { return util.ErrNotExist }

// ErrResolveDenied refuses a resolve or reopen by someone who may not.
type ErrResolveDenied struct{}

func (ErrResolveDenied) Error() string             { return "You cannot resolve or reopen this thread." }
func (ErrResolveDenied) RefusalStatus() int        { return http.StatusForbidden }
func (ErrResolveDenied) RetryAfterSeconds() string { return "" }

// ErrNoReplies refuses to resolve a comment that started no thread.
type ErrNoReplies struct{}

func (ErrNoReplies) Error() string             { return "This comment has no replies to resolve." }
func (ErrNoReplies) RefusalStatus() int        { return http.StatusUnprocessableEntity }
func (ErrNoReplies) RetryAfterSeconds() string { return "" }
