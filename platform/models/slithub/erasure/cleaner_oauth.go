// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken"
)

// models/auth imports the OAuth token model, so its cleaners are registered here (contract S20 section 3, C2 4.4,
// A-99): token rows go with the account, the scope list stays with its application and its setter becomes 0.
func init() {
	RegisterCleaner("slithub_oauth_token", slithub_oauthtoken_model.DeleteByUser)
	RegisterActorColumn("slithub_oauth_app_scope", "updated_by")
}
