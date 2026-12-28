// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRecordCLIRedaction(t *testing.T) {
	a := cliAfter([]string{"/usr/local/bin/gitea", "admin", "user", "change-password", "--username", "bob", "--password", "x1", "--password=x2", "--token", "x3", "--client-secret=x4", "-c", "/data/gitea/conf/app.ini"})
	assert.Equal(t, "admin user change-password --username bob --password [redacted] --password=[redacted] --token [redacted] --client-secret=[redacted] -c /data/gitea/conf/app.ini", a["command"])
	assert.NotEmpty(t, a["os_user"])
	a = cliAfter([]string{"gitea", "admin", "user", "change-password", "-u", "bob", "-p", "x5"})
	assert.Equal(t, "admin user change-password -u bob -p [redacted]", a["command"])
	a = cliAfter([]string{"gitea", "admin", "user", "change-password", "-u", "bob", "-p=x6"})
	assert.Equal(t, "admin user change-password -u bob -p=[redacted]", a["command"])
	a = cliAfter([]string{"gitea", "migrate-storage", "--type", "lfs", "--azureblob-account-key", "x7", "--azureblob-account-key=x8"})
	assert.Equal(t, "migrate-storage --type lfs --azureblob-account-key [redacted] --azureblob-account-key=[redacted]", a["command"])
	assert.Equal(t, "admin user list", cliAfter([]string{"gitea", "admin", "user", "list"})["command"])
}

func TestRecordCLIRedactionURLs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"gitea", "dump-repo", "--git_service", "git", "--clone_addr", "https://user:secret@host/r.git", "--repo_dir", "/tmp/d"}, "dump-repo --git_service git --clone_addr https://[redacted]@host/r.git --repo_dir /tmp/d"},
		{[]string{"gitea", "dump-repo", "--clone_addr=https://user:secret@host/r.git"}, "dump-repo --clone_addr=https://[redacted]@host/r.git"},
		{[]string{"gitea", "admin", "x", "https://user:secret@host/r.git"}, "admin x https://[redacted]@host/r.git"},
		{[]string{"gitea", "admin", "x", "redis://:pw@host:6379/0"}, "admin x redis://[redacted]@host:6379/0"},
	} {
		got := cliAfter(c.args)["command"].(string)
		assert.Equal(t, c.want, got)
		assert.NotContains(t, got, "secret")
		assert.NotContains(t, got, ":pw@")
	}
}
