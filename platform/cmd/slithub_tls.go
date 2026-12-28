// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-08-001

import (
	"context"
	"errors"
	"os"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_tlscert "gitea.dev/services/slithub/tlscert"

	"github.com/urfave/cli/v3"
)

func init() {
	slithub_tlscert.Settings = applyTLSSettings
}

// tlsAction runs fn with the database open and the command line as the audited actor.
func tlsAction(fn func(context.Context, *cli.Command) error) cli.ActionFunc {
	return func(ctx context.Context, c *cli.Command) error {
		if !setting.IsInTesting {
			if err := initDB(ctx); err != nil {
				return err
			}
		}
		return fn(cliAuditContext(ctx), c)
	}
}

// newSlithubTLSCommand takes paths only, never PEM text: the arguments of a command are logged.
func newSlithubTLSCommand() *cli.Command {
	return &cli.Command{
		Name:  "tls",
		Usage: "Manage the TLS certificate and the trusted certificate authorities",
		Commands: []*cli.Command{
			{
				Name:  "csr",
				Usage: "Create a certificate signing request and print it",
				Action: tlsAction(func(ctx context.Context, c *cli.Command) error {
					if err := slithub_tlscert.CreateCSR(ctx, user_model.NewCliUser()); err != nil {
						return err
					}
					info, err := slithub_tlscert.View(ctx, user_model.NewCliUser())
					if err != nil {
						return err
					}
					if info.CSR == "" {
						return errors.New("the signing request could not be read back")
					}
					cprintf(c, "%s", info.CSR)
					return nil
				}),
			},
			{
				Name:  "install",
				Usage: "Install a certificate chain and its private key",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "cert", Usage: "PEM file with the certificate chain", Required: true},
					&cli.StringFlag{Name: "key", Usage: "PEM file with the private key; leave out after csr"},
				},
				Action: tlsAction(func(ctx context.Context, c *cli.Command) error {
					chain, err := os.ReadFile(c.String("cert"))
					if err != nil {
						return err
					}
					var key []byte
					if path := c.String("key"); path != "" {
						if key, err = os.ReadFile(path); err != nil {
							return err
						}
					}
					if err := slithub_tlscert.Install(ctx, user_model.NewCliUser(), chain, key); err != nil {
						return err
					}
					cprintln(c, "The certificate is installed.")
					return nil
				}),
			},
			{
				Name:  "trust",
				Usage: "Set the certificate authorities that outbound calls trust beside the system store",
				Flags: []cli.Flag{&cli.StringFlag{Name: "file", Usage: "PEM file with the CA certificates", Required: true}},
				Action: tlsAction(func(ctx context.Context, c *cli.Command) error {
					bundle, err := os.ReadFile(c.String("file"))
					if err != nil {
						return err
					}
					shell := user_model.NewCliUser()
					shell.IsAdmin = true // the settings service knows no shell user
					if _, err := slithub_setting.Set(ctx, shell, registry.Scope{Kind: registry.ScopeInstance}, registry.KeyEgressCABundle, string(bundle)); err != nil {
						return err
					}
					cprintln(c, "The trusted certificate authorities are saved. Restart the server to apply.")
					return nil
				}),
			},
		},
	}
}
