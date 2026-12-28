// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ipallow

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"

	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/modules/slithub/netaddr"
)

// entryCount caches the number of rows of every list (-1: not loaded); ranges caches the parsed ranges per owner
// (an owner without entries maps to an empty slice). cacheGen counts resets: a load stores its result only when no
// reset ran since it read the generation, so a value read before a commit never lands after the reset that follows
// it (the pattern of models/slithub/ssoenforce, Reading (n)).
// shortcut: one process; a shared cache when slithub runs replicas
var (
	entryCount atomic.Int64
	cacheMu    sync.Mutex
	cacheGen   uint64
	ranges     = map[int64][]netip.Prefix{}
)

func init() { entryCount.Store(-1) }

// ResetCache forgets the count and the ranges; callers reset after the transaction of a list write.
func ResetCache() {
	cacheMu.Lock()
	cacheGen++
	entryCount.Store(-1)
	ranges = map[int64][]netip.Prefix{}
	cacheMu.Unlock()
}

func generation() uint64 {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	return cacheGen
}

// AnyList is a conservative hint for callers deciding whether to check policy.
func AnyList(ctx context.Context) bool {
	hasList, err := anyList(ctx)
	return hasList || err != nil
}

func anyList(ctx context.Context) (bool, error) {
	if n := entryCount.Load(); n >= 0 {
		return n > 0, nil
	}
	gen := generation()
	n, err := slithub_ipallow_model.Count(ctx)
	if err != nil {
		return false, err
	}
	cacheMu.Lock()
	if cacheGen == gen {
		entryCount.Store(n)
	}
	cacheMu.Unlock()
	return n > 0, nil
}

// rangesOf returns the ranges of each owner (cached); an owner without entries has an empty slice.
func rangesOf(ctx context.Context, owners []int64) (map[int64][]netip.Prefix, error) {
	out := make(map[int64][]netip.Prefix, len(owners))
	var missing []int64
	cacheMu.Lock()
	gen := cacheGen
	for _, o := range owners {
		if ps, ok := ranges[o]; ok {
			out[o] = ps
		} else {
			missing = append(missing, o)
		}
	}
	cacheMu.Unlock()
	if len(missing) == 0 {
		return out, nil
	}
	rows, err := slithub_ipallow_model.ListOwners(ctx, missing)
	if err != nil {
		return nil, err
	}
	loaded := make(map[int64][]netip.Prefix, len(missing))
	for _, o := range missing {
		cidrs := make([]string, 0, len(rows[o]))
		for _, e := range rows[o] {
			cidrs = append(cidrs, e.CIDR)
		}
		loaded[o] = netaddr.ParsePrefixes(cidrs)
		out[o] = loaded[o]
	}
	cacheMu.Lock()
	if cacheGen == gen {
		for o, ps := range loaded {
			ranges[o] = ps
		}
	}
	cacheMu.Unlock()
	return out, nil
}
