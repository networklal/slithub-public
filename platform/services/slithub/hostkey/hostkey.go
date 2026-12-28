// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package hostkey lists and rotates the host keys of the built-in SSH server (BR-ADMIN-08-005, contract S6
// D8 to D13).
package hostkey

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/generate"
	"gitea.dev/modules/log"
	slithub_hostkey "gitea.dev/modules/slithub/hostkey"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/ssh"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"

	gossh "golang.org/x/crypto/ssh"
)

var ActionSSHHostKeyRotate = audit_model.Define("ssh_host_key_rotate", "Rotated the SSH host keys.")

// ActionSSHHostKeyRotateFail records a rotation whose file renames failed after the commit (X4-27).
var ActionSSHHostKeyRotateFail = audit_model.Define("ssh_host_key_rotate_fail", "SSH host key rotation failed; the old keys stay in use.")

// rename is swapped by tests to inject a failed rename (X4-27).
var rename = os.Rename

const oldSuffix = ".old"

const newSuffix = ".slithub-new"

var rotateMu sync.Mutex

func view(signers []gossh.Signer) *structs.SlithubSSHHostKeys {
	out := &structs.SlithubSSHHostKeys{BuiltinServer: slithub_hostkey.Running(), Keys: []*structs.SlithubSSHHostKey{}}
	for _, s := range signers {
		pk := s.PublicKey()
		out.Keys = append(out.Keys, &structs.SlithubSSHHostKey{Type: pk.Type(), Fingerprint: gossh.FingerprintSHA256(pk)})
	}
	return out
}

func fingerprints(v *structs.SlithubSSHHostKeys) map[string]any {
	fps := make([]string, 0, len(v.Keys))
	for _, k := range v.Keys {
		fps = append(fps, k.Fingerprint)
	}
	return map[string]any{"fingerprints": fps}
}

// List returns the host keys the built-in SSH server offers (D9); no keys while it is off.
func List(ctx context.Context, doer *user_model.User) (*structs.SlithubSSHHostKeys, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	return view(slithub_hostkey.Signers(nil)), nil
}

func keyType(pk gossh.PublicKey) (generate.SSHKeyType, int, bool) {
	switch pk.Type() {
	case gossh.KeyAlgoRSA:
		return generate.SSHKeyRSA, int(registry.Int(registry.KeySSHHostKeyRSABits, registry.Scope{Kind: registry.ScopeInstance})), true
	case gossh.KeyAlgoECDSA256, gossh.KeyAlgoECDSA384, gossh.KeyAlgoECDSA521:
		return generate.SSHKeyECDSA, 0, true
	case gossh.KeyAlgoED25519:
		return generate.SSHKeyED25519, 0, true
	}
	return "", 0, false
}

func parseFile(path string) (gossh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return gossh.ParsePrivateKey(b)
}

func removeNew(files []string) {
	for _, f := range files {
		_ = os.Remove(f + newSuffix)
		_ = os.Remove(f + newSuffix + ".pub")
	}
}

// Rotate regenerates every loaded host key file with its own type and offers the new set to new connections
// (D11, D12), recording ssh_host_key_rotate with before and after fingerprints (D13).
func Rotate(ctx context.Context, doer *user_model.User) (*structs.SlithubSSHHostKeys, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	if !slithub_hostkey.Running() {
		return nil, util.NewAlreadyExistErrorf("builtin_server: rule ssh.start_ssh_server: host keys are managed outside the platform while the built-in SSH server is off")
	}
	rotateMu.Lock()
	defer rotateMu.Unlock()

	allFiles := slithub_hostkey.Files()
	var files []string
	var signers []gossh.Signer
	defer func() { removeNew(files) }() // no-op after the renames
	for _, f := range allFiles {
		cur, err := parseFile(f)
		if err != nil {
			continue // a file the server could not load stays as it is (H2)
		}
		kt, bits, ok := keyType(cur.PublicKey())
		if !ok {
			continue
		}
		files = append(files, f)
		if err := ssh.GenKeyPair(f+newSuffix, kt, bits); err != nil {
			return nil, fmt.Errorf("generate %s: %w", f, err)
		}
		s, err := parseFile(f + newSuffix)
		if err != nil {
			return nil, fmt.Errorf("parse new %s: %w", f, err)
		}
		signers = append(signers, s)
	}
	if len(files) == 0 {
		return nil, errors.New("no host key file to rotate")
	}
	before, after := view(slithub_hostkey.Signers(nil)), view(signers)
	defer removeOld(files)
	for _, f := range files { // rollback copies, so a failed rename after the commit can restore the old set (X4-27)
		if err := copyFile(f, f+oldSuffix); err != nil {
			return nil, err
		}
		if err := copyFile(f+".pub", f+".pub"+oldSuffix); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionSSHHostKeyRotate, audit.ScopeSystem(), fingerprints(before), fingerprints(after))
	})
	if err != nil {
		return nil, err
	}
	if rerr := renameAll(files); rerr != nil {
		failAfter := fingerprints(before)
		if xerr := restore(files); xerr != nil {
			failAfter["error"] = "rule rename: host key files were not all restored: " + xerr.Error()
		} else {
			failAfter["error"] = "rule rename: host key files were restored"
		}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			return slithub_audit.RecordTx(ctx, doer, ActionSSHHostKeyRotateFail, audit.ScopeSystem(), fingerprints(after), failAfter)
		}); err != nil {
			return nil, errors.Join(rerr, err)
		}
		return nil, fmt.Errorf("rotate host keys: %w", rerr)
	}
	slithub_hostkey.Store(allFiles, signers)
	return after, nil
}

func renameAll(files []string) error {
	for _, f := range files {
		if err := rename(f+newSuffix, f); err != nil {
			return err
		}
		if err := rename(f+newSuffix+".pub", f+".pub"); err != nil {
			return err
		}
	}
	return nil
}

// restore puts every file back from its rollback copy through the rename seam; each failure is logged and all are
// returned joined (X8-15).
func restore(files []string) error {
	var errs []error
	put := func(path string) {
		if err := rename(path+oldSuffix, path); err != nil {
			log.Error("slithub host key restore %s: %v", path, err)
			errs = append(errs, err)
		}
	}
	for _, f := range files {
		put(f)
		if _, err := os.Stat(f + ".pub" + oldSuffix); err == nil {
			put(f + ".pub")
		}
	}
	return errors.Join(errs...)
}

func removeOld(files []string) {
	for _, f := range files {
		_ = os.Remove(f + oldSuffix)
		_ = os.Remove(f + ".pub" + oldSuffix)
	}
}

// copyFile copies src to dst with mode 0600.
func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}
