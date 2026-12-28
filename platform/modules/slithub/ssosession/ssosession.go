// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ssosession keeps the SSO keys of a stored web session from being written back by a request that read
// the session before another request of the same browser session changed them (BR-IAM-03-005 #6, X16 4.2 (c)).
// Every request reads the whole session at its start and writes the whole session at its end, so without it a
// request of the open settings page that ends after the unlink restores the SSO keys the unlink deleted.
package ssosession

import (
	"sync"

	"gitea.com/go-chi/session"
)

type store struct {
	session.RawStore
	sid  string
	read func(string) (session.RawStore, error)
	lock *sync.RWMutex
	keys []string
	seen []any // the value of each key when the request read the session
}

// Guard reads sid through read and returns the store whose Release writes, for each of keys this request did not
// change, the value stored now instead of the value it read. lock is held for writing across that re-read and the
// write, so it must be the lock every other Release of the provider holds.
func Guard(sid string, read func(string) (session.RawStore, error), lock *sync.RWMutex, keys ...string) (session.RawStore, error) {
	raw, err := read(sid)
	if err != nil {
		return nil, err
	}
	s := &store{RawStore: raw, sid: sid, read: read, lock: lock, keys: keys, seen: make([]any, len(keys))}
	for i, k := range keys {
		s.seen[i] = raw.Get(k)
	}
	return s, nil
}

// Release writes the session; a re-read error writes nothing, so the stored keys stay as the other request left them.
// A request that read no SSO key releases as upstream does, without the provider lock (contract X17 4.5).
func (s *store) Release() error {
	if !s.readAny() {
		return s.RawStore.Release()
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	var fresh session.RawStore
	for i, k := range s.keys {
		// shortcut: only a key this request read and left unchanged is refreshed, so a session without SSO keys
		// takes neither the lock nor an extra read; a concurrent SSO sign-in of a request that read none can still
		// be lost (the unchanged upstream race).
		if s.seen[i] == nil || s.Get(k) != s.seen[i] {
			continue
		}
		if fresh == nil {
			var err error
			if fresh, err = s.read(s.sid); err != nil {
				return err
			}
		}
		if v := fresh.Get(k); v != nil {
			_ = s.Set(k, v)
		} else {
			_ = s.Delete(k)
		}
	}
	return s.RawStore.Release()
}

// readAny reports whether the request read any of the guarded keys.
func (s *store) readAny() bool {
	for _, v := range s.seen {
		if v != nil {
			return true
		}
	}
	return false
}
