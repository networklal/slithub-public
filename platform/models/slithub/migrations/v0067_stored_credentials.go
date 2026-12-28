// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"
	"regexp"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/modules/base"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/sealed"

	"xorm.io/xorm"
)

// Migration 67 seals or hashes the credentials that stand in clear (contract X28). It is not one
// transaction: a converted row carries its mark, so a second run continues with the rows that are left. No log line
// and no error holds a value or an address.

const (
	v67TypeOAuth2  = 6  // models/auth/source.go
	v67HookBatch   = 20 // an answer can have 1 MB
	v67HashLength  = 64
	v67CutResponse = "Delivery: "
)

// v67Address matches the start of the text that deliver.go stored for a *url.Error, address included.
var v67Address = regexp.MustCompile(`^Delivery: \w+ "(?:[^"\\]|\\.)*":[ ]`)

type v67RunnerToken struct {
	ID             int64  `xorm:"pk autoincr"`
	TokenEncrypted string `xorm:"TEXT"`
}

func (v67RunnerToken) TableName() string { return "action_runner_token" }

func v67StoredCredentials(_ context.Context, x db.EngineMigration) error {
	for _, step := range []struct {
		table string
		run   func(db.EngineMigration) (int, error)
	}{
		{"webhook", v67Webhooks},
		{"hook_task", v67HookTasks},
		{"login_source", v67LoginSources},
		{"external_login_user", v67ExternalLogins},
		{"action_runner_token", v67RunnerTokens},
		{"team_invite", v67TeamInvites},
		{"user_setting", v67PackageKeys},
	} {
		if ok, err := x.IsTableExist(step.table); err != nil {
			return err
		} else if !ok {
			continue // a bare test database has no upstream tables
		}
		n, err := step.run(x)
		if err != nil {
			return err
		}
		log.Info("slithub migration[67]: %s: %d rows converted", step.table, n)
	}
	return nil
}

// v67Seal answers the sealed form of a clear value; "" and a sealed value stay.
func v67Seal(v string) (string, bool, error) {
	if v == "" || strings.HasPrefix(v, sealed.Prefix) {
		return v, false, nil
	}
	enc, err := sealed.Seal(v)
	return enc, err == nil, err
}

// v67SealColumn seals one column of one row; key holds the arguments of where.
func v67SealColumn(x db.EngineMigration, table, column, value, where string, key ...any) (bool, error) {
	enc, changed, err := v67Seal(value)
	if err != nil || !changed {
		return false, err
	}
	_, err = x.Exec(append([]any{"UPDATE " + table + " SET " + column + " = ? WHERE " + where, enc}, key...)...)
	return true, err
}

func v67Webhooks(x db.EngineMigration) (int, error) {
	var rows []struct {
		ID     int64
		URL    string `xorm:"url"`
		Secret string
		Meta   string
	}
	if err := x.Table("webhook").Cols("id", "url", "secret", "meta").Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		converted := false
		for column, value := range map[string]string{"url": r.URL, "secret": r.Secret, "meta": r.Meta} {
			ok, err := v67SealColumn(x, "webhook", column, value, "id = ?", r.ID)
			if err != nil {
				return n, err
			}
			converted = converted || ok
		}
		if converted {
			n++
		}
	}
	return n, nil
}

func v67HookTasks(x db.EngineMigration) (int, error) {
	n, damaged, last := 0, 0, int64(0)
	for {
		var rows []struct {
			ID              int64
			RequestContent  string
			ResponseContent string
		}
		if err := x.Table("hook_task").Cols("id", "request_content", "response_content").
			Where("id > ? AND request_content IS NOT NULL AND request_content <> ''", last).
			Asc("id").Limit(v67HookBatch).Find(&rows); err != nil {
			return n, err
		}
		for _, r := range rows {
			last = r.ID
			request, response, bad := v67HookTask(r.RequestContent, r.ResponseContent)
			if bad {
				damaged++
			}
			if request == r.RequestContent && response == r.ResponseContent {
				continue
			}
			if _, err := x.Exec("UPDATE hook_task SET request_content = ?, response_content = ? WHERE id = ?", request, response, r.ID); err != nil {
				return n, err
			}
			n++
		}
		if len(rows) < v67HookBatch {
			break
		}
	}
	if damaged > 0 {
		log.Warn("slithub migration[67]: hook_task: %d rows could not be read and were emptied in part or whole", damaged)
	}
	return n, nil
}

// v67HookTask seals the request address and cuts it out of the response text. What cannot be read is emptied: the
// history page cannot show it and it may hold the address. A converted row comes back unchanged.
func v67HookTask(request, response string) (string, string, bool) {
	req := map[string]any{}
	if err := json.Unmarshal([]byte(request), &req); err != nil {
		return "", "", true
	}
	address, _ := req["url"].(string)
	enc, changed, err := v67Seal(address)
	if err != nil {
		return "", "", true
	}
	if !changed {
		return request, response, false
	}
	req["url"] = enc
	bs, err := json.Marshal(req)
	if err != nil {
		return "", "", true
	}
	if response == "" {
		return string(bs), "", false
	}
	res := map[string]any{}
	if err := json.Unmarshal([]byte(response), &res); err != nil {
		return string(bs), "", true
	}
	body, _ := res["body"].(string)
	cut := v67Address.ReplaceAllLiteralString(body, v67CutResponse)
	if cut == body {
		return string(bs), response, false
	}
	res["body"] = cut
	rs, err := json.Marshal(res)
	if err != nil {
		return string(bs), "", true
	}
	return string(bs), string(rs), false
}

func v67LoginSources(x db.EngineMigration) (int, error) {
	var rows []struct {
		ID  int64
		Cfg string
	}
	if err := x.Table("login_source").Cols("id", "cfg").Where("type = ?", v67TypeOAuth2).Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		cfg := map[string]any{}
		if r.Cfg == "" || json.UnmarshalHandleDoubleEncode([]byte(r.Cfg), &cfg) != nil {
			log.Warn("slithub migration[67]: login_source %d has no readable configuration and stays as it is", r.ID)
			continue
		}
		clear, _ := cfg["ClientSecret"].(string)
		if clear == "" {
			continue
		}
		enc, err := sealed.Seal(clear)
		if err != nil {
			return n, err
		}
		cfg["ClientSecretEncrypt"], cfg["ClientSecret"] = enc, ""
		bs, err := json.Marshal(cfg)
		if err != nil {
			return n, err
		}
		if _, err := x.Exec("UPDATE login_source SET cfg = ? WHERE id = ?", string(bs), r.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func v67ExternalLogins(x db.EngineMigration) (int, error) {
	var rows []struct {
		ExternalID        string
		LoginSourceID     int64
		AccessToken       string
		AccessTokenSecret string
		RefreshToken      string
	}
	if err := x.Table("external_login_user").Cols("external_id", "login_source_id", "access_token", "access_token_secret", "refresh_token").Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		converted := false
		for column, value := range map[string]string{"access_token": r.AccessToken, "access_token_secret": r.AccessTokenSecret, "refresh_token": r.RefreshToken} {
			ok, err := v67SealColumn(x, "external_login_user", column, value, "external_id = ? AND login_source_id = ?", r.ExternalID, r.LoginSourceID)
			if err != nil {
				return n, err
			}
			converted = converted || ok
		}
		if converted {
			n++
		}
	}
	return n, nil
}

func v67RunnerTokens(x db.EngineMigration) (int, error) {
	if _, err := x.SyncWithOptions(xorm.SyncOptions{IgnoreConstrains: true, IgnoreIndices: true}, new(v67RunnerToken)); err != nil {
		return 0, err
	}
	var rows []struct { // Table with a name reads soft-deleted rows too
		ID    int64
		Token string
	}
	if err := x.Table("action_runner_token").Cols("id", "token").Where("token_encrypted IS NULL OR token_encrypted = ''").Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if r.Token == "" {
			continue
		}
		enc, err := sealed.Seal(r.Token)
		if err != nil {
			return n, err
		}
		if _, err := x.Exec("UPDATE action_runner_token SET token = ?, token_encrypted = ? WHERE id = ?", base.EncodeSha256(r.Token), enc, r.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func v67TeamInvites(x db.EngineMigration) (int, error) {
	var rows []struct {
		ID    int64
		Token string
	}
	if err := x.Table("team_invite").Cols("id", "token").Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if r.Token == "" || len(r.Token) == v67HashLength {
			continue
		}
		if _, err := x.Exec("UPDATE team_invite SET token = ? WHERE id = ?", base.EncodeSha256(r.Token), r.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func v67PackageKeys(x db.EngineMigration) (int, error) {
	var rows []struct {
		ID           int64
		SettingValue string
	}
	if err := x.Table("user_setting").Cols("id", "setting_value").
		In("setting_key", "alpine.key.private", "arch.key.private", "debian.key.private", "rpm.key.private").Find(&rows); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		ok, err := v67SealColumn(x, "user_setting", "setting_value", r.SettingValue, "id = ?", r.ID)
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}
