// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-02-040

import (
	"gitea.dev/services/auth/source/oauth2"
	slithub_oidcpkce "gitea.dev/services/slithub/oidcpkce"

	"github.com/urfave/cli/v3"
)

// slithubUpdateOAuth applies the S45 flags of update-oauth (--pkce, --external-id-claim) when set and checks the
// client-secret rule on the result (contract S45 D5, D7, D10).
func slithubUpdateOAuth(c *cli.Command, cfg *oauth2.Source) error {
	if c.IsSet("pkce") {
		cfg.SlithubPKCE = c.Bool("pkce")
	}
	if c.IsSet("external-id-claim") {
		cfg.ExternalIDClaim = c.String("external-id-claim")
	}
	return slithub_oidcpkce.CheckSecret(cfg.Provider, cfg.ClientSecret, cfg.SlithubPKCE)
}
