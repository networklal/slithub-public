// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/bindcred"
)

// Frozen copy of models/slithub/directory.SourceOptions (contract S17 section 3).
type v17AuthSource struct {
	SourceID      int64 `xorm:"pk"`
	SigninEnabled bool  `xorm:"NOT NULL DEFAULT true"`
	AutoRegister  bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedUnix   int64 `xorm:"NOT NULL"`
}

func (v17AuthSource) TableName() string { return "slithub_auth_source" }

// Frozen login_source types: LDAP 2 and DLDAP 5 (models/auth/source.go:31, :34).
const (
	v17TypeLDAP  = 2
	v17TypeDLDAP = 5
)

func v17Directory(_ context.Context, x db.EngineMigration) error {
	if err := x.Sync(new(v17AuthSource)); err != nil {
		return err
	}
	if ok, err := x.IsTableExist("login_source"); err != nil || !ok {
		return err // a bare test database has no upstream tables
	}
	var rows []struct {
		ID  int64
		Cfg string
	}
	if err := x.Table("login_source").Cols("id", "cfg").In("type", v17TypeLDAP, v17TypeDLDAP).Find(&rows); err != nil {
		return err
	}
	for _, r := range rows {
		cfg := map[string]any{}
		if err := json.UnmarshalHandleDoubleEncode([]byte(r.Cfg), &cfg); err != nil {
			return err
		}
		dn, _ := cfg["BindDN"].(string)
		enc, _ := cfg["BindDNEncrypt"].(string)
		if dn == "" || enc != "" {
			continue
		}
		sealed, err := bindcred.Seal(dn)
		if err != nil {
			return err
		}
		cfg["BindDNEncrypt"], cfg["BindDN"] = sealed, ""
		bs, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if _, err := x.Exec("UPDATE login_source SET cfg = ? WHERE id = ?", string(bs), r.ID); err != nil {
			return err
		}
	}
	return nil
}
