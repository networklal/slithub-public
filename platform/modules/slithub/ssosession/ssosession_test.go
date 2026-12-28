// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssosession_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/ssosession"

	chisession "gitea.com/go-chi/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var ssoKeys = []string{session.KeySlithubSSOUID, session.KeySlithubSSOSource, session.KeySlithubSSOUntil}

func fileProvider(t *testing.T) *session.VirtualSessionProvider {
	cfg, err := json.Marshal(chisession.Options{Provider: "file", ProviderConfig: t.TempDir()})
	require.NoError(t, err)
	p := &session.VirtualSessionProvider{}
	require.NoError(t, p.Init(3600, string(cfg)))
	return p
}

func read(t *testing.T, p *session.VirtualSessionProvider, sid string) chisession.RawStore {
	s, err := p.Read(sid)
	require.NoError(t, err)
	return s
}

// A request of the same browser session that read the session before the unlink and ends after it must not write
// the SSO keys back (BR-IAM-03-005 #6, contract X16 4.2 (c)).
func TestStaleRequestKeepsUnlinkedSSOKeys(t *testing.T) {
	p := fileProvider(t)
	const sid = "0123456789abcdef"
	seed := read(t, p, sid)
	require.NoError(t, seed.Set(session.KeyUID, int64(7)))
	require.NoError(t, seed.Set(session.KeySlithubSSOUID, int64(7)))
	require.NoError(t, seed.Set(session.KeySlithubSSOSource, int64(3)))
	require.NoError(t, seed.Set(session.KeySlithubSSOUntil, int64(1<<40)))
	require.NoError(t, seed.Release())

	stale := read(t, p, sid)  // for example GET /user/stopwatches of the open settings page
	unlink := read(t, p, sid) // POST /user/settings/security/account_link
	for _, k := range ssoKeys {
		require.NoError(t, unlink.Delete(k))
	}
	require.NoError(t, unlink.Release())
	require.NoError(t, stale.Set("other", "kept")) // a change of the stale request to another key is still written
	require.NoError(t, stale.Release())

	after := read(t, p, sid)
	for _, k := range ssoKeys {
		assert.Nil(t, after.Get(k), k)
	}
	assert.Equal(t, int64(7), after.Get(session.KeyUID))
	assert.Equal(t, "kept", after.Get("other"))
}

// The keys a request sets itself (a new SSO sign-in) are written whatever an older request writes later.
func TestOwnSSOKeysWin(t *testing.T) {
	p := fileProvider(t)
	const sid = "fedcba9876543210"
	seed := read(t, p, sid)
	require.NoError(t, seed.Set(session.KeySlithubSSOSource, int64(3)))
	require.NoError(t, seed.Release())

	stale := read(t, p, sid)
	signin := read(t, p, sid)
	require.NoError(t, signin.Set(session.KeySlithubSSOSource, int64(4)))
	require.NoError(t, signin.Release())
	require.NoError(t, stale.Release())
	assert.Equal(t, int64(4), read(t, p, sid).Get(session.KeySlithubSSOSource))

	own := read(t, p, sid) // the unlink's own deletion is written
	require.NoError(t, own.Delete(session.KeySlithubSSOSource))
	require.NoError(t, own.Set(session.KeyUID, int64(7)))
	require.NoError(t, own.Release())
	assert.Nil(t, read(t, p, sid).Get(session.KeySlithubSSOSource))
}

func chiFileProvider(t *testing.T) *chisession.FileProvider {
	fp := &chisession.FileProvider{}
	require.NoError(t, fp.Init(3600, t.TempDir()))
	return fp
}

// A request that read no SSO key does not wait for the provider lock (contract X17 4.5).
func TestReleaseWithoutSSOKeyTakesNoLock(t *testing.T) {
	fp := chiFileProvider(t)
	const sid = "00112233445566778899"
	lock := &sync.RWMutex{}
	s, err := ssosession.Guard(sid, fp.Read, lock, ssoKeys...)
	require.NoError(t, err)
	require.NoError(t, s.Set("other", "v"))

	lock.Lock() // another request holds the write lock
	done := make(chan error, 1)
	go func() { done <- s.Release() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		lock.Unlock()
		t.Fatal("the release waited for the lock")
	}
	lock.Unlock()
	got, err := fp.Read(sid)
	require.NoError(t, err)
	assert.Equal(t, "v", got.Get("other"))
}

// A store that read an SSO key and whose re-read fails writes nothing (contract X17 4.5).
func TestReleaseRereadErrorWritesNothing(t *testing.T) {
	fp := chiFileProvider(t)
	const sid = "99887766554433221100"
	seed, err := fp.Read(sid)
	require.NoError(t, err)
	require.NoError(t, seed.Set(session.KeySlithubSSOSource, int64(3)))
	require.NoError(t, seed.Release())

	calls := 0
	failing := func(id string) (chisession.RawStore, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("re-read failed")
		}
		return fp.Read(id)
	}
	s, err := ssosession.Guard(sid, failing, &sync.RWMutex{}, ssoKeys...)
	require.NoError(t, err)
	require.NoError(t, s.Set("other", "lost"))
	require.Error(t, s.Release())

	after, err := fp.Read(sid)
	require.NoError(t, err)
	assert.Equal(t, int64(3), after.Get(session.KeySlithubSSOSource))
	assert.Nil(t, after.Get("other"), "nothing was written")
}

// A request that read the session before the authorisation was used must not write it back (contract W18-MIG01b 4.2). // slithub: BR-MIG-01-007
func TestStaleRequestKeepsRemovedGithubOAuthValues(t *testing.T) { // slithub: BR-MIG-01-007
	p := fileProvider(t)
	const sid = "00112233445566aa"
	keys := []string{session.KeySlithubGithubOAuthState, session.KeySlithubGithubOAuthGrant}
	seed := read(t, p, sid)
	for _, k := range keys {
		require.NoError(t, seed.Set(k, "value"))
	}
	require.NoError(t, seed.Release())

	stale, used := read(t, p, sid), read(t, p, sid)
	for _, k := range keys {
		require.NoError(t, used.Delete(k))
	}
	require.NoError(t, used.Set(session.KeyUID, int64(7)))
	require.NoError(t, used.Release())
	require.NoError(t, stale.Set("other", "kept"))
	require.NoError(t, stale.Release())

	after := read(t, p, sid)
	for _, k := range keys {
		assert.Nil(t, after.Get(k), k)
	}
}
