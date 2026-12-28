// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"

	"gitea.dev/modules/globallock"
	"gitea.dev/modules/log"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/util"
)

// maxBlocklistBytes caps a v4 blocklist body: 50,000 block IDs (the Azure block-blob limit) at 80 bytes each; no
// operator sets it (A-50, X11-36).
const maxBlocklistBytes = 4 << 20

// LimitChunkReader reads one byte past a declared chunk size, so a longer body fails the size check; an undeclared
// size (below 0) reads r as it is (BR-PLANS-06-015).
func LimitChunkReader(r io.Reader, size int64) io.Reader {
	if size >= 0 {
		return io.LimitReader(r, size+1)
	}
	return r
}

// CheckArtifactOrDrop checks size against actions.max_artifact_mb; over it, it deletes the n stored parts (errors
// logged) and returns the rule error (D-65).
func CheckArtifactOrDrop(st storage.ObjectStorage, size int64, n int, partPath func(int) string) error {
	err := CheckArtifactSize(size)
	if err == nil {
		return nil
	}
	for i := range n {
		if derr := st.Delete(partPath(i)); derr != nil {
			log.Error("slithub artifact part %s: delete: %v", partPath(i), derr)
		}
	}
	return err
}

// CheckArtifactParts refuses an undeclared length, else sums the stored parts under dir whose base name starts with
// prefix (skip, the part being replaced, excluded), adds adding and checks the total against actions.max_artifact_mb
// (D-65: v4 blocks and v3 chunks of one artifact cannot pile up past the limit).
func CheckArtifactParts(st storage.ObjectStorage, dir, prefix, skip string, adding int64) error {
	if adding < 0 {
		return ErrArtifactLength
	}
	total := adding
	err := st.IterateObjects(dir, func(fullPath string, obj storage.Object) error {
		base := path.Base(fullPath)
		if !strings.HasPrefix(base, prefix) || base == skip {
			return nil
		}
		fi, err := obj.Stat()
		if err != nil {
			return err
		}
		total += fi.Size()
		return nil
	})
	if err != nil {
		return err
	}
	return CheckArtifactSize(total)
}

// LockArtifact holds a per-artifact lock from the stored-size check through the save of a v4 block or a v3 chunk, so
// parallel uploads of one artifact cannot pass actions.max_artifact_mb (X11-36, BR-PLANS-06-015). The release it
// returns is never nil, so a caller may defer it before checking the error.
func LockArtifact(ctx context.Context, artifactID int64) (globallock.ReleaseFunc, error) {
	release, err := globallock.Lock(ctx, fmt.Sprintf("slithub_artifact_%d", artifactID))
	if err != nil || release == nil {
		return func() {}, err
	}
	return release, nil
}

// LimitBlocklist reads one byte past the blocklist cap, so CheckBlocklistSize sees an over-long body (X11-36).
func LimitBlocklist(r io.Reader) io.Reader {
	return io.LimitReader(r, maxBlocklistBytes+1)
}

// blocklistTmpSuffixLen is the length of the random suffix of a blocklist's temporary object, an internal robustness
// constant no operator sets (A-50, X13-07).
const blocklistTmpSuffixLen = 16

// SaveBlocklist saves a v4 blocklist body under name+".slithub-new-<random>" and copies it to name only when it is within the
// cap, so a rejected body keeps the earlier blocklist (X12-14, BR-PLANS-06-015); the storage has no rename. The
// temporary object is always deleted. The caller checks the returned size with CheckBlocklistSize.
func SaveBlocklist(st storage.ObjectStorage, name string, body io.Reader) (int64, error) {
	tmp := name + ".slithub-new-" + util.CryptoRandomString(blocklistTmpSuffixLen) // X13-07: parallel saves never share it
	defer func() {
		if err := st.Delete(tmp); err != nil {
			log.Error("slithub blocklist delete: %v", err)
		}
	}()
	n, err := st.Save(tmp, LimitBlocklist(body), -1)
	if err != nil || n > maxBlocklistBytes {
		return n, err
	}
	if _, err := storage.Copy(st, name, st, tmp); err != nil {
		return n, err
	}
	return n, nil
}

// CheckBlocklistSize refuses a stored blocklist of n bytes over the cap (X11-36).
func CheckBlocklistSize(n int64) error {
	if n > maxBlocklistBytes {
		return util.NewInvalidArgumentErrorf("artifact blocklist is over %d KiB (rule blocklist)", maxBlocklistBytes/1024)
	}
	return nil
}
