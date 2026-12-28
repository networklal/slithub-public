// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-03-001

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	slithub_saml "gitea.dev/services/slithub/saml"

	"github.com/urfave/cli/v3"
)

// microcmdAuthAddSaml registers a SAML source from pasted IdP metadata XML (contract S19 D5, F9 section 5).
func microcmdAuthAddSaml() *cli.Command {
	return &cli.Command{
		Name:  "add-saml",
		Usage: "Add new SAML authentication source",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "name", Usage: "Application Name", Required: true},
			&cli.StringFlag{Name: "metadata-xml", Usage: "IdP metadata XML", Required: true},
			&cli.BoolFlag{Name: "require-encrypted-assertions", Usage: "Refuse responses without an encrypted assertion"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			if !setting.IsInTesting {
				if err := initDB(ctx); err != nil {
					return err
				}
			}
			_, err := slithub_saml.CreateSource(ctx, user_model.NewCliUser(), c.String("name"), c.String("metadata-xml"), c.Bool("require-encrypted-assertions"))
			return err
		},
	}
}
