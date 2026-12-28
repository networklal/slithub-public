// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/slithub/testdb"
	"gitea.dev/modules/base"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/sealed"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

type v67tWebhook struct {
	ID     int64  `xorm:"pk autoincr"`
	URL    string `xorm:"'url' TEXT"`
	Secret string `xorm:"TEXT"`
	Meta   string `xorm:"TEXT"`
}

type v67tHookTask struct {
	ID              int64 `xorm:"pk autoincr"`
	RequestContent  string
	ResponseContent string
}

type v67tLoginSource struct {
	ID   int64 `xorm:"pk autoincr"`
	Type int
	Cfg  string `xorm:"TEXT"`
}

type v67tExternalLogin struct {
	ExternalID        string `xorm:"pk"`
	LoginSourceID     int64  `xorm:"pk"`
	AccessToken       string `xorm:"TEXT"`
	AccessTokenSecret string `xorm:"TEXT"`
	RefreshToken      string `xorm:"TEXT"`
}

type v67tRunnerToken struct {
	ID      int64  `xorm:"pk autoincr"`
	Token   string `xorm:"UNIQUE"`
	Deleted int64  `xorm:"deleted"`
}

type v67tTeamInvite struct {
	ID    int64 `xorm:"pk autoincr"`
	Token string
}

type v67tUserSetting struct {
	ID           int64  `xorm:"pk autoincr"`
	SettingKey   string `xorm:"varchar(255)"`
	SettingValue string `xorm:"text"`
}

func (v67tWebhook) TableName() string       { return "webhook" }
func (v67tHookTask) TableName() string      { return "hook_task" }
func (v67tLoginSource) TableName() string   { return "login_source" }
func (v67tExternalLogin) TableName() string { return "external_login_user" }
func (v67tRunnerToken) TableName() string   { return "action_runner_token" }
func (v67tTeamInvite) TableName() string    { return "team_invite" }
func (v67tUserSetting) TableName() string   { return "user_setting" }

func TestV67StoredCredentials(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "v67-test-key")()
	driver, conn, err := testdb.ConnStr(filepath.Join(t.TempDir(), "s.db")) // PostgreSQL too: the migration is raw SQL
	require.NoError(t, err)
	x, err := xorm.NewEngine(driver, conn)
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v67StoredCredentials(t.Context(), x), "tables missing")

	require.NoError(t, x.Sync(new(v67tWebhook), new(v67tHookTask), new(v67tLoginSource), new(v67tExternalLogin), new(v67tRunnerToken), new(v67tTeamInvite), new(v67tUserSetting)))
	exec := func(query string, args ...any) {
		_, err := x.Exec(append([]any{query}, args...)...)
		require.NoError(t, err)
	}
	hex32 := strings.Repeat("0a1b2c3d", 4)
	long := strings.Repeat("t", 200)
	exec("INSERT INTO webhook (id, url, secret, meta) VALUES (1, ?, ?, ?)", "http://example.test/url-mark", hex32, "meta-mark")
	exec("INSERT INTO webhook (id, url, secret, meta) VALUES (2, NULL, '', NULL)")

	task := func(id int64, request, response string) {
		exec("INSERT INTO hook_task (id, request_content, response_content) VALUES (?, ?, ?)", id, request, response)
	}
	request := `{"url":"http://u:pw@example.test/path-mark","http_method":"POST","headers":{},"body":"{}"}`
	response := func(body string) string {
		bs, err := json.Marshal(map[string]any{"status": 0, "headers": map[string]string{}, "body": body})
		require.NoError(t, err)
		return string(bs)
	}
	task(1, request, response(`Delivery: Post "http://u:***@example.test/path-mark": refused`))
	task(2, request, response(`Delivery: Get "http://other.test/redirect-mark": refused`))
	task(3, request, response(`Delivery: Post "http://example.test/a\"quote-mark": refused`))
	task(4, "not json path-mark", response("x"))
	task(5, request, "not json path-mark")
	for i := int64(6); i <= 2*v67HookBatch+5; i++ { // more than one batch
		task(i, request, "")
	}

	exec("INSERT INTO login_source (id, type, cfg) VALUES (1, 6, ?)", `{"ClientID":"k","ClientSecret":"client-mark"}`)
	exec("INSERT INTO login_source (id, type, cfg) VALUES (2, 6, NULL)")
	exec("INSERT INTO login_source (id, type, cfg) VALUES (3, 6, '')")
	exec("INSERT INTO login_source (id, type, cfg) VALUES (4, 6, 'not json')")
	exec("INSERT INTO external_login_user (external_id, login_source_id, access_token, access_token_secret, refresh_token) VALUES ('a', 1, 'access-mark', NULL, ?)", hex32)
	exec("INSERT INTO action_runner_token (id, token, deleted) VALUES (1, 'runner-mark', 0)")
	exec("INSERT INTO action_runner_token (id, token, deleted) VALUES (2, ?, 1700000000)", long)
	exec("INSERT INTO team_invite (id, token) VALUES (1, 'invite-mark-25-characters')")
	exec("INSERT INTO user_setting (id, setting_key, setting_value) VALUES (1, 'debian.key.private', 'key-mark')")
	exec("INSERT INTO user_setting (id, setting_key, setting_value) VALUES (2, 'debian.key.public', 'public-mark')")

	// a stop after the first table: the next run continues with the rows that are left
	_, err = v67Webhooks(x)
	require.NoError(t, err)
	dump := func() map[string][]map[string]string {
		out := map[string][]map[string]string{}
		for _, q := range []string{
			"SELECT * FROM webhook ORDER BY id", "SELECT * FROM hook_task ORDER BY id", "SELECT * FROM login_source ORDER BY id",
			"SELECT * FROM external_login_user", "SELECT * FROM action_runner_token ORDER BY id", "SELECT * FROM team_invite", "SELECT * FROM user_setting ORDER BY id",
		} {
			rows, err := x.QueryString(q)
			require.NoError(t, err)
			out[q] = rows
		}
		return out
	}
	require.NoError(t, v67StoredCredentials(t.Context(), x))
	first := dump()
	require.NoError(t, v67StoredCredentials(t.Context(), x))
	assert.Equal(t, first, dump(), "the second run changes nothing")

	row := func(query string) map[string]string {
		rows, err := x.QueryString(query)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		return rows[0]
	}
	open := func(v string) string {
		require.True(t, strings.HasPrefix(v, sealed.Prefix))
		plain, err := sealed.Open(v)
		require.NoError(t, err)
		return plain
	}
	w := row("SELECT * FROM webhook WHERE id = 1")
	assert.Equal(t, []string{"http://example.test/url-mark", hex32, "meta-mark"}, []string{open(w["url"]), open(w["secret"]), open(w["meta"])})
	w = row("SELECT * FROM webhook WHERE id = 2")
	assert.Equal(t, []string{"", "", ""}, []string{w["url"], w["secret"], w["meta"]})

	for _, id := range []string{"1", "2", "3", "45"} {
		h := row("SELECT * FROM hook_task WHERE id = " + id)
		assert.NotContains(t, h["request_content"]+h["response_content"], "-mark", id)
		req := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(h["request_content"]), &req))
		assert.Equal(t, "http://u:pw@example.test/path-mark", open(req["url"].(string)), id)
		if id != "45" {
			res := map[string]any{}
			require.NoError(t, json.Unmarshal([]byte(h["response_content"]), &res))
			assert.Equal(t, "Delivery: refused", res["body"], id)
		}
	}
	h := row("SELECT * FROM hook_task WHERE id = 4")
	assert.Empty(t, h["request_content"]+h["response_content"])
	h = row("SELECT * FROM hook_task WHERE id = 5")
	assert.Empty(t, h["response_content"])
	assert.Contains(t, h["request_content"], sealed.Prefix)

	cfg := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(row("SELECT cfg FROM login_source WHERE id = 1")["cfg"]), &cfg))
	assert.Equal(t, "", cfg["ClientSecret"])
	assert.Equal(t, "client-mark", open(cfg["ClientSecretEncrypt"].(string)))
	assert.Equal(t, "not json", row("SELECT cfg FROM login_source WHERE id = 4")["cfg"])

	e := row("SELECT * FROM external_login_user")
	assert.Equal(t, []string{"access-mark", "", hex32}, []string{open(e["access_token"]), e["access_token_secret"], open(e["refresh_token"])})

	for id, token := range map[string]string{"1": "runner-mark", "2": long} {
		r := row("SELECT * FROM action_runner_token WHERE id = " + id)
		assert.Equal(t, base.EncodeSha256(token), r["token"])
		assert.Equal(t, token, open(r["token_encrypted"]))
	}
	assert.Equal(t, base.EncodeSha256("invite-mark-25-characters"), row("SELECT token FROM team_invite")["token"])
	assert.Equal(t, "key-mark", open(row("SELECT setting_value FROM user_setting WHERE id = 1")["setting_value"]))
	assert.Equal(t, "public-mark", row("SELECT setting_value FROM user_setting WHERE id = 2")["setting_value"])
}
