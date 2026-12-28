// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package queue // slithub: BR-ADMIN-05-011

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithubFakeRedis answers the queue commands from a list and a set in memory; it never calls next, so there is no network.
type slithubFakeRedis struct {
	list []string
	set  map[string]bool
	// after may change the answer of a command, once it has been applied or instead of applying it
	after map[string]func(redis.Cmder, func() error) error
}

func (f *slithubFakeRedis) DialHook(next redis.DialHook) redis.DialHook {
	return func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no network") }
}

func (f *slithubFakeRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (f *slithubFakeRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		apply := func() error { return f.apply(cmd) }
		if fn := f.after[cmd.Name()]; fn != nil {
			return fn(cmd, apply)
		}
		return apply()
	}
}

func (f *slithubFakeRedis) apply(cmd redis.Cmder) error {
	arg := func() string {
		if b, ok := cmd.Args()[2].([]byte); ok {
			return string(b)
		}
		return cmd.Args()[2].(string)
	}
	switch cmd.Name() {
	case "llen":
		cmd.(*redis.IntCmd).SetVal(int64(len(f.list)))
	case "sadd":
		if !f.set[arg()] {
			f.set[arg()] = true
			cmd.(*redis.IntCmd).SetVal(1)
		}
	case "rpush":
		f.list = append(f.list, arg())
	case "lpop":
		if len(f.list) == 0 {
			return redis.Nil
		}
		cmd.(*redis.StringCmd).SetVal(f.list[0])
		f.list = f.list[1:]
	case "srem":
		delete(f.set, arg())
	case "sismember":
		cmd.(*redis.BoolCmd).SetVal(f.set[arg()])
	case "lpos":
		i := slices.Index(f.list, arg())
		if i < 0 {
			return redis.Nil
		}
		cmd.(*redis.IntCmd).SetVal(int64(i))
	default:
		return errors.New("unexpected command " + cmd.Name())
	}
	return nil
}

func slithubFakeQueue(t *testing.T) (*baseRedis, *slithubFakeRedis, context.Context) {
	fake := &slithubFakeRedis{set: map[string]bool{}, after: map[string]func(redis.Cmder, func() error) error{}}
	client := redis.NewClient(&redis.Options{})
	client.AddHook(fake)
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cfg := &BaseConfig{QueueFullName: "q", SetFullName: "q_unique", Length: 10}
	return &baseRedis{cfg: cfg, client: client, isUnique: true, baseQueueNotifiable: newBaseQueueNotifiable()}, fake, ctx
}

func TestSlithubRedisRepeatedSAdd(t *testing.T) {
	q, fake, ctx := slithubFakeQueue(t)
	// applied, but the answer is 0, as when the reply is lost and the client repeats the command
	fake.after["sadd"] = func(cmd redis.Cmder, apply func() error) error {
		err := apply()
		cmd.(*redis.IntCmd).SetVal(0)
		return err
	}
	require.NoError(t, q.PushItem(ctx, []byte("a")))
	data, err := q.PopItem(ctx)
	require.NoError(t, err)
	assert.Equal(t, "a", string(data))
}

func TestSlithubRedisStaleSetEntry(t *testing.T) {
	q, fake, ctx := slithubFakeQueue(t)
	fake.set["a"] = true
	has, err := q.HasItem(ctx, []byte("a"))
	require.NoError(t, err)
	assert.False(t, has)
	require.NoError(t, q.PushItem(ctx, []byte("a")))
	assert.Equal(t, []string{"a"}, fake.list)
}

func TestSlithubRedisLostSRem(t *testing.T) {
	q, fake, ctx := slithubFakeQueue(t)
	fake.after["srem"] = func(redis.Cmder, func() error) error { return errors.New("connection lost") }
	require.NoError(t, q.PushItem(ctx, []byte("a")))
	data, err := q.PopItem(ctx)
	require.NoError(t, err)
	assert.Equal(t, "a", string(data))
	has, err := q.HasItem(ctx, []byte("a"))
	require.NoError(t, err)
	assert.False(t, has)
	require.NoError(t, q.PushItem(ctx, []byte("a")))
}

func TestSlithubRedisDuplicate(t *testing.T) {
	q, fake, ctx := slithubFakeQueue(t)
	require.NoError(t, q.PushItem(ctx, []byte("a")))
	require.ErrorIs(t, q.PushItem(ctx, []byte("a")), ErrAlreadyInQueue)
	has, err := q.HasItem(ctx, []byte("a"))
	require.NoError(t, err)
	assert.True(t, has)
	assert.Len(t, fake.list, 1)
}

func TestSlithubRedisLPosError(t *testing.T) {
	q, fake, ctx := slithubFakeQueue(t)
	fake.set["a"] = true
	lposErr := errors.New("lpos failed")
	fake.after["lpos"] = func(redis.Cmder, func() error) error { return lposErr }
	require.ErrorIs(t, q.PushItem(ctx, []byte("a")), lposErr)
	_, err := q.HasItem(ctx, []byte("a"))
	require.ErrorIs(t, err, lposErr)
	assert.Empty(t, fake.list)
}
