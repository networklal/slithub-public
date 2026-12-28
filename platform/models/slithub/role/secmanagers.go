// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// InstanceSecurityManagerIDs are the users holding the instance Security Manager role or a custom instance role based
// on it, each once (BR-COLLAB-03-029).
func InstanceSecurityManagerIDs(ctx context.Context) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).Table("slithub_role_assignment").
		Where(instanceSecurityCond().And(builder.Eq{"principal_type": PrincipalUser})).
		Distinct("principal_id").Asc("principal_id").Find(&ids)
}
