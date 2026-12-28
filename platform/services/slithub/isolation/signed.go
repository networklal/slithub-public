// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package isolation

import (
	"net/http"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/contenthost"
	auth_service "gitea.dev/services/auth"
)

// SignedContentKey marks in the request data that the doer comes from a signed link: there is no session, so the SSO
// rule reads the stored session row (D13).
const SignedContentKey = "SlithubSignedContent"

// SignedContentURL signs in the user of a verified signed link of the content host. It never writes the session.
type SignedContentURL struct{}

var _ auth_service.Method = &SignedContentURL{}

// Name names the method.
func (*SignedContentURL) Name() string { return "slithub_content_url" }

// Verify returns nobody unless the host rule put a user into the request, and nobody for a user who may not sign in.
func (*SignedContentURL) Verify(req *http.Request, _ http.ResponseWriter, store auth_service.DataStore, _ auth_service.SessionStore) (*user_model.User, error) {
	uid := contenthost.SignedUser(req.Context())
	if uid <= 0 {
		return nil, nil //nolint:nilnil // the method is not applicable
	}
	u, err := user_model.GetUserByID(req.Context(), uid)
	if err != nil {
		// the error is not returned: the caller would log it for a content request (D22); nobody is signed in
		return nil, nil //nolint:nilnil,nilerr // fail closed, the answer follows D12
	}
	if !u.IsActive || u.ProhibitLogin || !u.IsIndividual() {
		return nil, nil //nolint:nilnil // nobody: the answer goes to the source page
	}
	store.GetData()[SignedContentKey] = true
	return u, nil
}
