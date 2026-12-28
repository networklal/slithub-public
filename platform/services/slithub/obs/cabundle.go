// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"context"

	audit_model "gitea.dev/models/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ActionLogforwardCAUpdate records a change of logforward.ca_bundle with the certificate fingerprints (contract S48 D13).
var ActionLogforwardCAUpdate = audit_model.Define("logforward_ca_update", "Changed the CA bundle of log forwarding over TLS.")

func init() {
	slithub_setting.OnChange(registry.KeyLogforwardCABundle, func(ctx context.Context, doer *user_model.User, before, after any) error {
		b, _ := before.(string)
		a, _ := after.(string)
		return slithub_audit.RecordTx(ctx, doer, ActionLogforwardCAUpdate, audit.ScopeSystem(),
			map[string]any{"sha256": egress.CABundleFingerprints(b)}, map[string]any{"sha256": egress.CABundleFingerprints(a)})
	})
}
