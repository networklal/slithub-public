// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"context"
	"fmt"

	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/registry"
)

// verifyOnWrite holds the checks that run on writes only: the save check of subdomain isolation (BR-ADMIN-08-011)
// and the receiver half of the CA bundle check (contract S48 D11 (2)). It runs only in the write paths
// (Set, SetMany, SetManyAs, the document import), right after registry.Validate and before any transaction;
// reads, Load and the export never dial. An empty value is skipped (nothing to dial with). What the check did goes
// into the report of ctx.
func verifyOnWrite(ctx context.Context, key string, v any) error {
	if key == registry.KeySecuritySubdomainIsolation && v == true { // contract S50 4.7: the save check of the switch
		if err := contenthost.Check(); err != nil {
			return fmt.Errorf("value: %w", err)
		}
		return nil
	}
	pem, ok := v.(string)
	if key != registry.KeyLogforwardCABundle || !ok || pem == "" || registry.CABundleVerify == nil {
		return nil
	}
	if err := registry.CABundleVerify(ctx, pem); err != nil {
		return fmt.Errorf("value: %w", err)
	}
	return nil
}
