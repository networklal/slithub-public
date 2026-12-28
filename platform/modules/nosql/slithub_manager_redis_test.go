// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package nosql // slithub: BR-ADMIN-05-011

import (
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Standalone and monitored stores, each with TLS on and off; no connection is opened.
func TestSlithubRedisModes(t *testing.T) {
	m := &Manager{ctx: t.Context(), RedisConnections: map[string]*redisClientHolder{}}
	for _, c := range []struct {
		conn, addr string
		tls        bool
	}{
		{"redis://store:6379/0", "store:6379", false},
		{"rediss://store:6379/0", "store:6379", true},
		{"redis+sentinel://monitor:26379/0?mastername=cache", "FailoverClient", false},
		{"rediss+sentinel://monitor:26379/0?mastername=cache", "FailoverClient", true},
	} {
		holder, ok := m.getRedisClient(c.conn).(*redisClientHolder)
		require.True(t, ok, c.conn)
		client, ok := holder.UniversalClient.(*redis.Client)
		require.True(t, ok, c.conn)
		opts := client.Options()
		assert.Equal(t, c.addr, opts.Addr, c.conn)
		if c.tls {
			require.NotNil(t, opts.TLSConfig, c.conn)
			assert.False(t, opts.TLSConfig.InsecureSkipVerify, c.conn)
		} else {
			assert.Nil(t, opts.TLSConfig, c.conn)
		}
		require.NoError(t, client.Close())
	}
}
