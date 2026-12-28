// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-04-005

import (
	"context"
	"net/url"

	user_model "gitea.dev/models/user"
	base "gitea.dev/modules/migration"
	slithub_migimport "gitea.dev/services/slithub/migimport"
)

var slithubPrecheck = slithub_migimport.Precheck // a variable for the tests

// PrecheckPrivateEmail runs the pre-start email-privacy check on the address the handler checked, never on one the
// source reports. An address that is not clearly remote and allowed skips it; the import's own checks decide then.
func PrecheckPrivateEmail(ctx context.Context, doer *user_model.User, opts MigrateOptions) error {
	addr := opts.CloneAddr
	if opts.AuthToken != "" || opts.AuthUsername != "" {
		var err error
		if addr, err = (base.NullDownloader{}).FormatCloneURL(opts, addr); err != nil {
			return nil
		}
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme == "" || u.Scheme == "file" || IsMigrateURLAllowed(addr, doer) != nil {
		return nil
	}
	return slithubPrecheck(ctx, doer, addr)
}
