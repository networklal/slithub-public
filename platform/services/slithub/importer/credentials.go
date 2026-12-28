// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package importer

import (
	"context"
	"net/url"
	"strings"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
)

// ForgetDoer clears the stored source credential of the unfinished imports of a deleted account: nothing can run them
// again (contract W19-CLEAN part G). A finished task is already clean.
func ForgetDoer(ctx context.Context, userID int64) error {
	_, err := db.GetEngine(ctx).Where("doer_id = ? AND status <> ?", userID, structs.TaskStatusFinished).
		Cols("payload_content").Update(&admin_model.Task{PayloadContent: "{}"})
	return err
}

// Credentials maps the credentials of a Bitbucket start: the access token is the clone password (RM-3). The token is
// cleared, because FormatCloneURL would otherwise replace the user information with "oauth2:<token>" (A-422).
func Credentials(key, user, password, token string) (string, string, string) {
	if key != "bitbucketserver" && key != "bitbucketcloud" {
		return user, password, token
	}
	if token != "" && password == "" {
		if user == "" {
			user = "x-token-auth"
		}
		password = token
	}
	return user, password, ""
}

// OriginalURL is the source address as it is stored: without user information.
func OriginalURL(addr string) string {
	addr = strings.TrimSpace(addr)
	u, err := url.Parse(addr)
	if err != nil {
		return util.SanitizeCredentialURLs(addr)
	}
	if u.User == nil {
		return addr
	}
	u.User = nil
	return u.String()
}
