// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-06-011

import (
	"context"

	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/storage"
	slithub_backup "gitea.dev/services/slithub/backup"

	"github.com/urfave/cli/v3"
)

// initBackupCLI loads the settings, the database, the storages and git for gitea backup and gitea restore.
func initBackupCLI(ctx context.Context) error {
	setting.DisableLoggerInit()
	setting.LoadSettings()
	if err := initDB(ctx); err != nil {
		return err
	}
	if err := storage.Init(); err != nil {
		return err
	}
	return git.InitSimple()
}

func newSlithubBackupCommand() *cli.Command {
	return &cli.Command{
		Name:  "backup",
		Usage: "Write a full backup archive (zip) in the snapshot layout of the built-in backup service",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Required: true, Usage: "Path of the zip file to create (must not exist)"},
			&cli.StringFlag{Name: "from-remote", Usage: "Fetch this archive of the remote target into --file instead of making a backup; an unknown name prints the names at the target"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if c.IsSet("from-remote") { // BR-ADMIN-06-008: no database, so it works on a new server
				setting.DisableLoggerInit()
				setting.LoadSettings()
				return slithub_backup.FetchRemote(ctx, c.String("from-remote"), c.String("file"), c.Root().Writer)
			}
			if err := initBackupCLI(ctx); err != nil {
				return err
			}
			return slithub_backup.RunCommand(ctx, c.String("file"), c.Root().Writer)
		},
	}
}

func newSlithubRestoreCommand() *cli.Command {
	return &cli.Command{
		Name:  "restore",
		Usage: "Restore an archive or snapshot made by gitea backup into an empty instance; the version check refuses an archive made by another version",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Required: true, Usage: "Archive (zip) or snapshot directory made by gitea backup"},
			&cli.BoolFlag{Name: "force", Usage: "restore into a non-empty instance: drops every table and empties the data directories first"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if err := initBackupCLI(ctx); err != nil {
				return err
			}
			return slithub_backup.Restore(ctx, c.String("file"), c.Bool("force"), c.Root().Writer)
		},
	}
}
