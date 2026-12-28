// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	git_model "gitea.dev/models/git"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/util"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/repository/files"
	slithub_history "gitea.dev/services/slithub/history"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithub: BR-REPO-02-053
func TestFileWriteErrorStatus(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		status  int
		message string
	}{
		{"push rejected", &git.ErrPushRejected{Message: "refused by push rule"}, http.StatusForbidden, "refused by push rule"},
		{"push rejected, wrapped", fmt.Errorf("wrapped: %w", &git.ErrPushRejected{Message: "refused by push rule"}), http.StatusForbidden, "refused by push rule"},
		{"user cannot commit", files.ErrUserCannotCommit{UserName: "u"}, http.StatusForbidden, ""},
		{"branch exists", git_model.ErrBranchAlreadyExists{BranchName: "b"}, http.StatusUnprocessableEntity, ""},
		{"not exist", util.ErrNotExist, http.StatusNotFound, ""},
		{"bad sha", slithub_history.ErrBadSHA{}, http.StatusUnprocessableEntity, "sha must be a commit ID"},
		{"conflict", slithub_history.ErrConflict{Branch: "main"}, http.StatusConflict, "the commit does not apply cleanly to main"},
		{"plain error", errors.New("boom"), http.StatusInternalServerError, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/repos/user2/repo1/cherrypick/abcd")
			fileWriteError(ctx, c.err)
			assert.Equal(t, c.status, resp.Code)
			if c.message != "" {
				var body struct {
					Message string `json:"message"`
				}
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
				assert.Equal(t, c.message, body.Message)
			}
		})
	}
}

// slithub: BR-REPO-02-051
func TestHistoryReadErrorStatus(t *testing.T) {
	for err, status := range map[error]int{
		util.ErrNotExist:                         http.StatusNotFound,
		slithub_history.ErrBadSHA{}:              http.StatusUnprocessableEntity,
		slithub_history.ErrMissingRefs{}:         http.StatusUnprocessableEntity,
		slithub_history.ErrRangeTooLarge{Max: 1}: http.StatusUnprocessableEntity,
		errors.New("boom"):                       http.StatusInternalServerError,
	} {
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/repos/user2/repo1/changelog")
		historyReadError(ctx, err)
		assert.Equal(t, status, resp.Code, err.Error())
	}
}

// slithub: BR-REPO-02-052
func TestBlameErrorStatus(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		status  int
		message string
	}{
		{"not exist", util.ErrNotExist, http.StatusNotFound, ""},
		{"not text", slithub_history.ErrNotText, http.StatusUnprocessableEntity, "blame applies to text files"},
		{"too large", slithub_history.ErrTooLarge, http.StatusUnprocessableEntity, "file too large for blame"},
		{"too many lines", slithub_history.ErrTooManyLines, http.StatusUnprocessableEntity, "blame applies to files of at most 10000 lines"},
		{"timeout", slithub_history.ErrBlameTimeout, http.StatusUnprocessableEntity, "blame did not finish within the time limit"},
		{"timeout, wrapped", fmt.Errorf("run: %w", slithub_history.ErrBlameTimeout), http.StatusUnprocessableEntity, "run: blame did not finish within the time limit"},
		{"plain error", errors.New("boom"), http.StatusInternalServerError, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/repos/user2/repo1/blame/README.md")
			blameError(ctx, c.err)
			assert.Equal(t, c.status, resp.Code)
			if c.message != "" {
				var body struct {
					Message string `json:"message"`
				}
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
				assert.Equal(t, c.message, body.Message)
			}
		})
	}
}
