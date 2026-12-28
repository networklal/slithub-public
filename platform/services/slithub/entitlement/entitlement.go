// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package entitlement publishes the single all-features catalog of the instance (S23, BR-PLANS-01-001, -019).
// There is one edition: no code reads the catalog to grant or refuse a feature, and no entry depends on a plan.
package entitlement

import (
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
)

// StateEnabled is the entitlement state of every entry.
const StateEnabled = "enabled"

// Lifecycle states of an entry.
const LifecycleGA, LifecyclePreview = "ga", "preview"

// List returns a copy of the whole catalog. It reads no scope and no doer attribute, so it is the same for every
// caller of the instance (019 #2); the doer is only checked to be present (architecture section 5, point 4).
func List(doer *user_model.User) ([]*structs.SlithubFeature, error) {
	if doer == nil {
		return nil, util.ErrPermissionDenied
	}
	out := make([]*structs.SlithubFeature, len(catalog))
	for i := range catalog {
		e := catalog[i]
		out[i] = &e
	}
	return out, nil
}
