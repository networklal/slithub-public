// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v6GitHook is a frozen copy of models/slithub/policy.GitHook (S2 contract section 3).
type v6GitHook struct {
	ID          int64  `xorm:"pk autoincr"`
	HookType    string `xorm:"VARCHAR(16) NOT NULL UNIQUE(s)"`
	Name        string `xorm:"VARCHAR(64) NOT NULL UNIQUE(s)"`
	Content     string `xorm:"TEXT NOT NULL"`
	Mode        string `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedBy   int64  `xorm:"NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
}

func (v6GitHook) TableName() string { return "slithub_git_hook" }

// v6VariableProtection is a frozen copy of models/slithub/policy.VariableProtection.
type v6VariableProtection struct {
	VariableID  int64 `xorm:"pk"`
	CreatedUnix int64 `xorm:"NOT NULL"`
}

func (v6VariableProtection) TableName() string { return "slithub_variable_protection" }

func v6CreatePolicy(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v6GitHook), new(v6VariableProtection))
}
