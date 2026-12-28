// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package netaddr

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSSHClient(t *testing.T) {
	assert.Equal(t, "192.0.2.7", SSHClient("192.0.2.7 51000 10.0.0.1 22"))
	assert.Equal(t, "2001:db8::1", SSHClient("2001:db8::1 51000 2001:db8::2 22"))
	assert.Equal(t, "192.0.2.7", SSHClient("::ffff:192.0.2.7 1 10.0.0.1 22"), "v4-mapped is unmapped")
	assert.Empty(t, SSHClient(""))
	assert.Empty(t, SSHClient("garbage 1 2 3"))
}

func TestSSHConnection(t *testing.T) {
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 51000}
	local := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 2222}
	assert.Equal(t, "192.0.2.7 51000 10.0.0.1 2222", SSHConnection(remote, local))
	assert.Equal(t, "192.0.2.7", SSHClient(SSHConnection(remote, local)))
	v6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}
	assert.Equal(t, "2001:db8::1", SSHClient(SSHConnection(v6, local)))
	assert.Empty(t, SSHClient(SSHConnection(nil, local)), "no remote address: no client")
	assert.Empty(t, SSHClient(SSHConnection(&net.UnixAddr{Name: "x"}, local)), "garbage")
}
