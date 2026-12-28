// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-02-040

import (
	"context"
	"os"

	slithub_mail "gitea.dev/services/slithub/mail"

	"github.com/urfave/cli/v3"
)

// newSlithubMailCredentialsCommand is the only editor of mail-credentials.enc (C1 4.6, BR-ADMIN-02-040); the
// editor logic is slithub_mail.Edit (A-47).
func newSlithubMailCredentialsCommand() *cli.Command {
	return &cli.Command{
		Name:  "mail-credentials",
		Usage: "Edit the encrypted mail credentials file (SMTP user and password)",
		Action: func(ctx context.Context, c *cli.Command) error {
			if err := initDB(ctx); err != nil {
				return err
			}
			editor := os.Getenv("EDITOR")
			if editor == "" {
				editor = "vi"
			}
			return slithub_mail.Edit(cliAuditContext(ctx), editor, os.Stdin, c.Root().Writer, c.Root().ErrWriter)
		},
	}
}
