// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ipallow

import (
	"context"
	"net/netip"
	"strings"

	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/netaddr"
)

// guardedOrgPages and guardedAPIRoutes are the page and route suffixes of Reading (k) after /org/{org}/ and
// /api/v1/orgs/{org}/.
var (
	guardedOrgPages  = []string{"settings", "settings/ip_allowlist", "settings/ip_allowlist/check", "settings/ip_allowlist/delete"}
	guardedAPIRoutes = []string{"ip_allowlist", "ip_allowlist/check"}
)

// GuardedPath reports whether path is one of the exact settings and allow-list paths that owners and site
// administrators always reach (Reading (k)); AppSubURL is trimmed and a trailing slash accepted.
func GuardedPath(path string) bool {
	p := strings.TrimSuffix(strings.TrimPrefix(path, setting.AppSubURL), "/")
	if rest, ok := strings.CutPrefix(p, "/org/"); ok {
		_, after, ok := strings.Cut(rest, "/")
		return ok && contains(guardedOrgPages, after)
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/orgs/"); ok {
		_, after, ok := strings.Cut(rest, "/")
		if !ok {
			return false
		}
		if contains(guardedAPIRoutes, after) {
			return true
		}
		id, found := strings.CutPrefix(after, "ip_allowlist/")
		return found && id != "" && strings.Trim(id, "0123456789") == ""
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// pathOwners is ownerID followed by its ancestors (Reading (f)).
func pathOwners(ownerID int64) []int64 {
	return append([]int64{ownerID}, grouptree.Ancestors(ownerID)...)
}

// decide answers whether a list is in force for ownerID and whether addr passes it (Reading (f)): an address in an
// instance range passes; else it must lie in every list on the path that holds entries.
func decide(ctx context.Context, ownerID int64, addr string) (inForce, allowed bool, err error) {
	hasList, err := anyList(ctx)
	if err != nil {
		return true, false, err
	}
	if !hasList {
		return false, true, nil
	}
	owners := pathOwners(ownerID)
	lists, err := rangesOf(ctx, append(owners, 0))
	if err != nil {
		return true, false, err
	}
	var inPath [][]netip.Prefix
	for _, o := range owners {
		if len(lists[o]) > 0 {
			inPath = append(inPath, lists[o])
		}
	}
	if len(inPath) == 0 {
		return false, true, nil
	}
	if addr == "" {
		return true, false, nil
	}
	if netaddr.Contains(lists[0], addr) {
		return true, true, nil
	}
	for _, ps := range inPath {
		if !netaddr.Contains(ps, addr) {
			return true, false, nil
		}
	}
	return true, true, nil
}

// Refused reports whether a request to a resource of ownerID from the client address of ctx is refused by the IP
// allow lists (contract S47 4.1). Anonymous requests, site administrators and job tokens are not exempt; on a
// guarded path (GuardedPath) owners of ownerID and site administrators pass. Any lookup error refuses.
func Refused(ctx context.Context, ownerID int64, doer *user_model.User, path string) bool {
	addr := AddrFrom(ctx)
	inForce, allowed, err := decide(ctx, ownerID, addr)
	if err != nil {
		log.Error("slithub ipallow: lists of %d: %v", ownerID, err)
		return true
	}
	if !inForce || allowed {
		return false
	}
	if doer != nil && GuardedPath(path) {
		if doer.IsAdmin {
			return false
		}
		owner, err := grouprole.IsOwner(ctx, doer, ownerID)
		if err != nil {
			log.Error("slithub ipallow: owner %d of %d: %v", doer.ID, ownerID, err)
			return true
		}
		if owner {
			return false
		}
	}
	return true
}

// InForce reports whether a list is in force for ownerID (0: whether the instance list holds an entry).
func InForce(ctx context.Context, ownerID int64) (bool, error) {
	if ownerID == 0 {
		lists, err := rangesOf(ctx, []int64{0})
		return len(lists[0]) > 0, err
	}
	inForce, _, err := decide(ctx, ownerID, "")
	return inForce, err
}
