// Copyright 2025 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package session

const (
	KeyUID = "uid"

	KeyImpersonatorData = "impersonatorData"

	KeyUserHasTwoFactorAuth = "userHasTwoFactorAuth"

	// KeySignInMethod records how the current session was authenticated so logout
	// can decide whether RP-initiated OIDC logout is appropriate.
	KeySignInMethod = "signInMethod"

	SignInMethodOAuth2 = "oauth2"

	KeySlithubPasskey    = "slithubPasskey"    // slithub: BR-IAM-01-001
	KeySlithubReauthUnix = "slithubReauthUnix" // slithub: BR-IAM-01-010
	KeySlithubSessionID  = "slithubSessionID"  // slithub: BR-IAM-01-028
	KeySlithubSSOSource  = "slithubSSOSource"  // slithub: BR-IAM-03-005
	KeySlithubSSOUntil   = "slithubSSOUntil"   // slithub: BR-IAM-03-005
	KeySlithubSSOUID     = "slithubSSOUID"     // slithub: BR-IAM-03-005

	KeySlithubGithubOAuthState = "slithubGithubOAuthState" // slithub: BR-MIG-01-007
	KeySlithubGithubOAuthGrant = "slithubGithubOAuthGrant" // slithub: BR-MIG-01-007
)
