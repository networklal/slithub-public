// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-01-005

import (
	"context"

	"gitea.dev/modules/setting"
	slithub_auth "gitea.dev/services/slithub/auth"

	"github.com/urfave/cli/v3"
)

// microcmdAuthRestoreSignin turns web password sign-in back on from the shell (contract S4 D9, BR-IAM-01-005 #2).
func microcmdAuthRestoreSignin() *cli.Command {
	return &cli.Command{
		Name:  "restore-signin",
		Usage: "Turn web password sign-in back on (auth.password_signin_enabled); restart the service to apply it",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "username",
				Aliases:  []string{"u"},
				Usage:    "A site administrator recorded as the actor",
				Required: true,
			},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if !setting.IsInTesting {
				if err := initDB(ctx); err != nil {
					return err
				}
			}
			if err := slithub_auth.RestorePasswordSigninByName(ctx, c.String("username")); err != nil {
				return err
			}
			cprintf(c, "password sign-in restored; restart the service to apply it\n")
			return nil
		},
	}
}
