// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_gpgkey "gitea.dev/services/slithub/gpgkey"
	user_service "gitea.dev/services/user"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// gpgBlockEnd closes one armored public key block of the gpg_keys attribute.
const gpgBlockEnd = "-----END PGP PUBLIC KEY BLOCK-----"

func attr(attrs map[string]any, key string) (string, bool) {
	v, ok := attrs[key].(string)
	return strings.TrimSpace(v), ok
}

func sshFingerprints(ctx context.Context, u *user_model.User, source *auth.Source) []string {
	keys, err := db.Find[asymkey_model.PublicKey](ctx, asymkey_model.FindPublicKeyOptions{OwnerID: u.ID, LoginSourceID: source.ID})
	if err != nil {
		log.Error("saml: list keys of user %d: %v", u.ID, err)
	}
	out := []string{}
	for _, k := range keys {
		out = append(out, k.Fingerprint)
	}
	return out
}

func gpgKeyIDs(ctx context.Context, u *user_model.User) []string {
	keys, err := db.Find[asymkey_model.GPGKey](ctx, asymkey_model.FindGPGKeyOptions{OwnerID: u.ID})
	if err != nil {
		log.Error("saml: list gpg keys of user %d: %v", u.ID, err)
	}
	out := []string{}
	for _, k := range keys {
		out = append(out, k.KeyID)
	}
	return out
}

func minus(a, b []string) []string {
	out := []string{}
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

// gpgBlock is one armored public key block of the gpg_keys attribute that passed the checks of AddGPGKey.
type gpgBlock struct {
	armored string
	keyID   string
}

// acceptableGPGBlocks parses the attribute outside any transaction and keeps the blocks AddGPGKey accepts: a parsable
// armored key whose key IDs are not used yet and whose every entity names an activated email of the user (the checks
// of models/asymkey AddGPGKey and parseGPGKey). It never deletes (D12).
func acceptableGPGBlocks(ctx context.Context, u *user_model.User, value string) []gpgBlock {
	emails, err := user_model.GetEmailAddresses(ctx, u.ID)
	if err != nil {
		log.Error("saml: list emails of user %d: %v", u.ID, err)
		return nil
	}
	seen := map[string]bool{}
	out := []gpgBlock{}
	for block := range strings.SplitSeq(value, gpgBlockEnd) {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		block += "\n" + gpgBlockEnd + "\n"
		if len(block) > slithub_gpgkey.MaxContentBytes { // Add would refuse it, and its error would end the sign-in
			log.Warn("saml: user %d: a gpg_keys value is too large", u.ID)
			continue
		}
		ents, err := asymkey_model.CheckArmoredGPGKeyString(block)
		if err != nil || len(ents) == 0 {
			log.Warn("saml: user %d: a gpg_keys value is not an armored public key", u.ID)
			continue
		}
		ok := true
		for _, e := range ents {
			id := e.PrimaryKey.KeyIdString()
			if existing, err := asymkey_model.FindGPGKeyWithSubKeys(ctx, id); err != nil || len(existing) > 0 || seen[id] {
				ok = false
				break
			}
			if !entityHasUserEmail(e.Identities, emails) {
				log.Warn("saml: user %d: gpg key %s names no activated email of the user", u.ID, id)
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		for _, e := range ents {
			seen[e.PrimaryKey.KeyIdString()] = true
		}
		out = append(out, gpgBlock{armored: block, keyID: ents[0].PrimaryKey.KeyIdString()})
	}
	return out
}

func entityHasUserEmail(idents map[string]*openpgp.Identity, emails []*user_model.EmailAddress) bool {
	for _, ident := range idents {
		if ident.Revoked(time.Now()) || ident.UserId == nil {
			continue
		}
		email := strings.ToLower(strings.TrimSpace(ident.UserId.Email))
		for _, e := range emails {
			if e.IsActivated && e.LowerEmail == email {
				return true
			}
		}
	}
	return false
}

// SyncManaged applies the assertion attributes to a managed user (D12, 003 #2): full name, SSH keys, GPG keys and
// the two limits, in one transaction with saml_managed_sync when anything changed. Other users are left alone.
func SyncManaged(ctx context.Context, source *auth.Source, u *user_model.User, attrs map[string]any) error {
	if !isManaged(u, source) {
		return nil
	}
	ctx = audit.WithDoer(ctx, user_model.NewAuthSourceUser())
	rewrite := false
	// GPG blocks are checked before the transaction, so that the AddGPGKey calls inside it pass: a failed nested
	// transaction would roll back the whole sync (models/db WithTx closes the shared session on error).
	var gpgBlocks []gpgBlock
	if v, ok := attr(attrs, "gpg_keys"); ok && v != "" {
		gpgBlocks = acceptableGPGBlocks(ctx, u, v)
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		sshBefore, gpgBefore := sshFingerprints(ctx, u, source), gpgKeyIDs(ctx, u)
		before := map[string]any{"source": source.Name, "full_name": u.FullName, "ssh_key_fingerprints": sshBefore, "gpg_key_ids": gpgBefore,
			"allow_create_organization": u.AllowCreateOrganization, "max_repo_creation": u.MaxRepoCreation}
		gpgAdded := []string{}
		for _, b := range gpgBlocks {
			if _, _, err := slithub_gpgkey.Add(ctx, user_model.NewAuthSourceUser(), u, b.armored, "", ""); err != nil {
				return err
			}
			gpgAdded = append(gpgAdded, b.keyID)
		}
		changed := len(gpgAdded) > 0
		opts := &user_service.UpdateOptions{}
		if v, ok := attr(attrs, "full_name"); ok && v != u.FullName {
			opts.FullName, changed = optional.Some(v), true
		}
		if v, ok := attr(attrs, "ssh_keys"); ok {
			var keys []string
			for _, k := range strings.Split(v, "\n") {
				if k = strings.TrimSpace(k); k != "" {
					keys = append(keys, k)
				}
			}
			if asymkey_model.SynchronizePublicKeys(ctx, u, source, keys, true) {
				rewrite, changed = true, true
			}
		}
		if c := Cfg(source); c != nil && c.OrgID == 0 { // D-58: group limits come from instance sources only
			if v, ok := attr(attrs, "can_create_group"); ok {
				if b, err := strconv.ParseBool(v); err == nil && b != u.AllowCreateOrganization {
					opts.AllowCreateOrganization, changed = optional.Some(b), true
				}
			}
			if v, ok := attr(attrs, "projects_limit"); ok {
				if n, err := strconv.Atoi(v); err == nil && n >= -1 && n != u.MaxRepoCreation {
					opts.MaxRepoCreation, changed = optional.Some(n), true
				}
			}
		}
		if !changed {
			return nil
		}
		if err := user_service.UpdateUser(ctx, u, opts); err != nil {
			return err
		}
		sshAfter := sshFingerprints(ctx, u, source)
		after := map[string]any{"source": source.Name, "full_name": u.FullName, "ssh_key_fingerprints": sshAfter, "gpg_key_ids": gpgKeyIDs(ctx, u),
			"allow_create_organization": u.AllowCreateOrganization, "max_repo_creation": u.MaxRepoCreation,
			"ssh_keys_added": minus(sshAfter, sshBefore), "ssh_keys_removed": minus(sshBefore, sshAfter), "gpg_keys_added": gpgAdded}
		return slithub_audit.RecordTx(ctx, user_model.NewAuthSourceUser(), ActionManagedSync, audit.ScopeFromUser(u), before, after)
	})
	if err == nil && rewrite {
		if err := asymkey_service.RewriteAllPublicKeys(ctx); err != nil {
			log.Error("saml: rewrite authorized keys: %v", err)
		}
	}
	return err
}
