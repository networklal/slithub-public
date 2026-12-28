// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-07-019

import (
	"context"
	"fmt"

	slithub_obs "gitea.dev/services/slithub/obs"

	"github.com/urfave/cli/v3"
)

func newSlithubSupportBundleCommand() *cli.Command {
	return &cli.Command{
		Name:  "support-bundle",
		Usage: "Write a redacted support bundle (zip) for this node",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "extended", Usage: "Add rotated logs and a disk report"},
			&cli.IntFlag{Name: "days", Usage: "Days of logs to include (default: bundle.standard_days or bundle.extended_days)"},
			&cli.StringFlag{Name: "output", Usage: "Path of the zip file (default: /data/support/slithub-support-<time>.zip)"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if err := initDB(ctx); err != nil {
				return err
			}
			line, err := slithub_obs.WriteBundleFile(ctx, c.Bool("extended"), int(c.Int("days")), c.String("output"))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(c.Root().Writer, line)
			return nil
		},
	}
}
