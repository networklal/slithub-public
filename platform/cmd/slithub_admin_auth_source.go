// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-02-033

import (
	"context"
	"fmt"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	slithub_directory "gitea.dev/services/slithub/directory"

	"github.com/urfave/cli/v3"
)

// microcmdAuthSourceOptions sets the sign-in switch and the auto-registration flag of a source (contract S17 D16).
func microcmdAuthSourceOptions() *cli.Command {
	return &cli.Command{
		Name:  "source-options",
		Usage: "Set the sign-in switch and the auto-registration flag of an authentication source",
		Flags: []cli.Flag{
			&cli.Int64Flag{Name: "id", Usage: "ID of the authentication source", Required: true},
			&cli.BoolFlag{Name: "signin-enabled", Usage: "Allow sign-in through this source (sync and import keep running)"},
			&cli.BoolFlag{Name: "auto-register", Usage: "Create an account at first sign-in through this OAuth2 provider"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if !setting.IsInTesting {
				if err := initDB(ctx); err != nil {
					return err
				}
			}
			flag := func(name string) optional.Option[bool] {
				if c.IsSet(name) {
					return optional.Some(c.Bool(name))
				}
				return optional.None[bool]()
			}
			id := c.Int64("id")
			err := slithub_directory.SetSourceOptions(ctx, user_model.NewCliUser(), id, flag("signin-enabled"), flag("auto-register"))
			if auth.IsErrSourceNotExist(err) {
				return fmt.Errorf("source %d not found", id)
			}
			return err
		},
	}
}
