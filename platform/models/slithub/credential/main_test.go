// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
)

// testAccessToken is a frozen copy of the access_token columns: models/auth imports this package, so the tests
// register the table themselves for the TokenStates join.
type testAccessToken struct {
	ID             int64 `xorm:"pk autoincr"`
	UID            int64 `xorm:"INDEX"`
	Name           string
	TokenHash      string `xorm:"UNIQUE"`
	TokenSalt      string
	TokenLastEight string `xorm:"INDEX token_last_eight"`
	Scope          string
	CreatedUnix    int64 `xorm:"INDEX"`
	UpdatedUnix    int64 `xorm:"INDEX"`
}

func (testAccessToken) TableName() string { return "access_token" }

// testResourceToken is a frozen copy of slithub_resource_token (models/slithub/tokenscope, S26), which the
// inventory sources join; this package cannot import tokenscope.
type testResourceToken struct {
	UserID int64  `xorm:"pk"`
	Kind   string `xorm:"VARCHAR(16) NOT NULL"`
}

func (testResourceToken) TableName() string { return "slithub_resource_token" }

func TestMain(m *testing.M) {
	db.RegisterModel(new(testAccessToken))
	db.RegisterModel(new(testResourceToken))
	for _, bean := range inventoryBeans {
		db.RegisterModel(bean)
	}
	// only the access_token fixtures: the inventory tables are frozen copies that the tests fill (contract S22)
	unittest.MainTest(m, &unittest.TestOptions{FixtureFiles: []string{"access_token.yml", "slithub_setting.yml"}})
}
