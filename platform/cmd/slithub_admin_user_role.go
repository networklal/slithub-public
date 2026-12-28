// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-01-030

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	slithub_identity "gitea.dev/services/slithub/identity"

	"github.com/urfave/cli/v3"
)

// microcmdUserPromote and microcmdUserDemote change the site administrator flag from the shell (contract S1,
// BR-ADMIN-01-030 #3, #4).
func microcmdUserPromote() *cli.Command {
	return userRoleCommand("promote", "Grant site administrator rights to a user", true)
}

func microcmdUserDemote() *cli.Command {
	return userRoleCommand("demote", "Remove site administrator rights from a user", false)
}

func userRoleCommand(name, usage string, admin bool) *cli.Command {
	return &cli.Command{
		Name:  name,
		Usage: usage,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "username",
				Aliases:  []string{"u"},
				Usage:    "The user to change",
				Required: true,
			},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if !setting.IsInTesting {
				if err := initDB(ctx); err != nil {
					return err
				}
			}
			u, err := slithub_identity.SetSiteAdminByName(ctx, user_model.NewCliUser(), c.String("username"), admin)
			if err != nil {
				return err
			}
			if admin {
				cprintf(c, "%s is now a site administrator\n", u.Name)
			} else {
				cprintf(c, "%s is no longer a site administrator\n", u.Name)
			}
			return nil
		},
	}
}
