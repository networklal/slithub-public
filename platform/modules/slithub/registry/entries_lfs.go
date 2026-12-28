// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyLFSEnabled switches Git LFS per organisation and repository; the instance switch stays app.ini
// LFS_START_SERVER (contract W18-REPO0407 D11, BR-REPO-07-002).
const KeyLFSEnabled = "lfs.enabled"

// KeyLFSForkMaxObjects is the most Git LFS objects a repository may have to be forked (BR-ADMIN-04-031).
const KeyLFSForkMaxObjects = "lfs.fork_max_objects"

func init() {
	e := switchEntry(KeyLFSEnabled, "Accept Git LFS uploads of repositories (with the instance LFS server on).", []ScopeKind{ScopeOrg, ScopeRepo}, true, false)
	e.Default = func() any { return true }
	e.OwnerLockable, e.RepoAdmins = true, true
	register(e)
	register(adminLimit(KeyLFSForkMaxObjects, "objects", "Most Git LFS objects a repository may have to be forked (BR-ADMIN-04-031).", 100000, 1, 100000000))
}
