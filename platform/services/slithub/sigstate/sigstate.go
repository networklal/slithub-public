// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sigstate is the one place that completes a signature verification: revocation, the e-mail identity rule,
// verification records and the badge details (BR-REPO-06-021, -027; contract W18-REPO06b D1, D2 and amendments).
// services/asymkey wraps its own verification with Verify, so no caller can pass by.
package sigstate

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/slithub/gpgkeystate"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/cachegroup"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/sigdetail"
	"gitea.dev/services/slithub/x509sig"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	reasonRevoked         = "slithub.gpg.key_revoked"
	reasonEmail           = "slithub.gpg.email_not_identity"
	reasonRetrievalFailed = "gpg.error.failed_retrieval_gpg_keys"

	cacheGroupImport = "SlithubGPGImport"
)

// isRevoked is a variable so a test can make the read fail.
var isRevoked = gpgkeystate.IsRevoked

// Upstream is the verification of services/asymkey, received as a value so that this package does not import it.
type Upstream func(context.Context, *git.Commit, *user_model.User) *asymkey_model.CommitVerification

// Verify returns the platform's answer for a commit (or a tag read as a commit).
// platform answers only with the platform's own signing keys, or nil.
func Verify(ctx context.Context, c *git.Commit, committer *user_model.User, upstream, platform Upstream) *asymkey_model.CommitVerification {
	if c.Signature != nil && strings.HasPrefix(c.Signature.Signature, x509sig.BeginLine) {
		return checkX509(ctx, c, committer)
	}
	v := upstream(ctx, c, committer)
	if c.Signature == nil {
		return v
	}
	// every signature without the SSH prefix goes to the GPG parser, which skips text before the armor
	kind := sigdetail.TypeGPG
	if strings.HasPrefix(c.Signature.Signature, "-----BEGIN SSH SIGNATURE-----") {
		kind = sigdetail.TypeSSH
	}
	var recorded string // the fingerprint of a record that answered
	if kind == sigdetail.TypeGPG {
		var failed bool
		if v.Verified && v.SigningKey != nil && v.SigningKey.OwnerID > 0 {
			v, failed = checkUserKey(ctx, c, v)
			// anyone can register the platform's public key as an own subkey: a refusal must not take its signatures away
			if !v.Verified && !failed {
				if own := platform(ctx, c, v.CommittingUser); own != nil {
					v = own
				}
			}
		}
		if !v.Verified && !failed {
			v, recorded = fromRecord(ctx, c, v)
		}
	}
	v.SlithubDetails = details(c, v, kind, recorded)
	return v
}

func refused(v *asymkey_model.CommitVerification, reason, keyID string) *asymkey_model.CommitVerification {
	return &asymkey_model.CommitVerification{CommittingUser: v.CommittingUser, Reason: reason, SigningKey: &asymkey_model.GPGKey{KeyID: keyID}}
}

func primaryID(k *asymkey_model.GPGKey) string {
	// PostgreSQL pads the empty CHAR(16) of a primary key row with spaces
	if strings.TrimSpace(k.PrimaryKeyID) != "" {
		return k.PrimaryKeyID
	}
	return k.KeyID
}

func signer(ctx context.Context, ownerID int64) (*user_model.User, error) {
	u, err := cache.GetWithContextCache(ctx, cachegroup.User, ownerID, user_model.GetUserByID)
	if user_model.IsErrUserNotExist(err) || (err == nil && u == nil) {
		return user_model.NewGhostUser(), nil
	}
	return u, err
}

// checkUserKey judges a result verified with a user's key. The candidates are the rows of the account that holds the
// committer e-mail; when it has none, only the first row, for the reason. So other accounts that registered the same
// key can neither decide nor multiply the work. The first candidate that is neither revoked nor refused wins. failed means the state could not be read.
func checkUserKey(ctx context.Context, c *git.Commit, v *asymkey_model.CommitVerification) (_ *asymkey_model.CommitVerification, failed bool) {
	keyID := v.SigningKey.KeyID
	fail := func(err error) (*asymkey_model.CommitVerification, bool) {
		log.Error("sigstate: key %s: %v", keyID, err)
		return refused(v, reasonRetrievalFailed, keyID), true
	}
	keys, err := cache.GetWithContextCache(ctx, cachegroup.GPGKeyWithSubKeys, keyID, asymkey_model.FindGPGKeyWithSubKeys)
	if err != nil {
		return fail(err)
	}
	keys = slices.DeleteFunc(slices.Clone(keys), func(k *asymkey_model.GPGKey) bool { return k.Content != v.SigningKey.Content })
	others := func(k *asymkey_model.GPGKey) bool { return k.OwnerID != v.CommittingUser.ID }
	if own := slices.DeleteFunc(slices.Clone(keys), others); v.CommittingUser.ID > 0 && len(own) > 0 {
		keys = own
	} else if len(keys) > 1 {
		keys = keys[:1]
	}
	reason := ""
	for _, k := range keys {
		why, err := judge(ctx, c, k)
		if err != nil {
			return fail(err)
		}
		if why != "" {
			if reason == "" {
				reason = why
			}
			continue
		}
		owner, err := signer(ctx, k.OwnerID)
		if err != nil {
			return fail(err)
		}
		res := *v
		res.SigningKey, res.SigningUser, res.SigningEmail, res.Reason = k, owner, c.Committer.Email, owner.Name+" / "+k.KeyID
		if c.ID != nil {
			gpgkeystate.Record(ctx, gpgkeystate.VerifiedObject{
				KeyID: k.KeyID, PrimaryKeyID: primaryID(k), OwnerID: k.OwnerID, ObjectID: c.ID.String(),
				Fingerprint: fingerprint(k), Email: c.Committer.Email,
			})
		}
		return &res, false
	}
	if reason == "" { // no stored row holds the key that verified: nothing can be judged
		reason = reasonRetrievalFailed
	}
	return refused(v, reason, keyID), false
}

// judge returns why the stored row cannot vouch for the commit, or "".
func judge(ctx context.Context, c *git.Commit, k *asymkey_model.GPGKey) (string, error) {
	p := primaryID(k)
	revoked, err := isRevoked(ctx, p, k.KeyID)
	if err != nil {
		return "", err
	}
	if revoked {
		return reasonRevoked, nil
	}
	entities, err := cache.GetWithContextCache(ctx, cacheGroupImport, p, importedEntities)
	if err != nil {
		return "", err
	}
	// the stored text may carry a revocation recorded before the table existed
	for _, e := range entities {
		primary, subkeys := gpgkeystate.Revocations(e)
		if primary || slices.Contains(subkeys, k.KeyID) {
			return reasonRevoked, nil
		}
	}

	var identities []string
	if len(entities) > 0 {
		for _, e := range entities {
			for _, ident := range e.Identities {
				if ident.UserId != nil && !ident.Revoked(time.Now()) {
					identities = append(identities, strings.TrimSpace(ident.UserId.Email))
				}
			}
		}
	} else { // no import row: the e-mails of the primary key row
		rows, err := cache.GetWithContextCache(ctx, cachegroup.GPGKeyWithSubKeys, p, asymkey_model.FindGPGKeyWithSubKeys)
		if err != nil {
			return "", err
		}
		for _, row := range rows {
			if row.OwnerID == k.OwnerID && primaryID(row) == row.KeyID {
				for _, e := range row.Emails {
					identities = append(identities, e.Email)
				}
			}
		}
	}
	same := func(email string) bool { return strings.EqualFold(email, c.Committer.Email) }
	if !slices.ContainsFunc(identities, same) {
		return reasonEmail, nil
	}
	addresses, err := cache.GetWithContextCache(ctx, cachegroup.UserEmailAddresses, k.OwnerID, user_model.GetEmailAddresses)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(addresses, func(a *user_model.EmailAddress) bool { return a.IsActivated && same(a.Email) }) {
		return reasonEmail, nil
	}
	return "", nil
}

// importedEntities returns the entities of the uploaded text whose primary key is primaryKeyID (none: no import row).
func importedEntities(ctx context.Context, primaryKeyID string) ([]*openpgp.Entity, error) {
	imp, err := asymkey_model.GetGPGImportByKeyID(ctx, primaryKeyID)
	if asymkey_model.IsErrGPGKeyImportNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	list, err := asymkey_model.CheckArmoredGPGKeyString(imp.Content)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(e *openpgp.Entity) bool { return e.PrimaryKey.KeyIdString() != primaryKeyID }), nil
}

// fromRecord answers for an object that was verified before its key was removed.
func fromRecord(ctx context.Context, c *git.Commit, v *asymkey_model.CommitVerification) (*asymkey_model.CommitVerification, string) {
	sig, err := asymkey_model.ExtractSignature(c.Signature.Signature)
	if err != nil || c.ID == nil {
		return v, ""
	}
	keyID := asymkey_model.TryGetKeyIDFromSignature(sig)
	if keyID == "" {
		return v, ""
	}
	rec, err := cache.GetWithContextCache(ctx, "SlithubGPGRecord", keyID+" "+c.ID.String(), func(ctx context.Context, _ string) (*gpgkeystate.VerifiedObject, error) {
		return gpgkeystate.Lookup(ctx, keyID, c.ID.String())
	})
	if err != nil {
		log.Error("sigstate: record of key %s: %v", keyID, err)
	}
	if err != nil || rec == nil {
		return v, ""
	}
	keys, err := cache.GetWithContextCache(ctx, cachegroup.GPGKeyWithSubKeys, keyID, asymkey_model.FindGPGKeyWithSubKeys)
	if err != nil {
		log.Error("sigstate: key %s: %v", keyID, err)
		return refused(v, reasonRetrievalFailed, keyID), ""
	}
	if slices.ContainsFunc(keys, func(k *asymkey_model.GPGKey) bool { return primaryID(k) == rec.PrimaryKeyID }) {
		return v, "" // the key is registered: it is judged live
	}
	revoked, err := isRevoked(ctx, rec.PrimaryKeyID, rec.KeyID)
	if err == nil && revoked {
		return refused(v, reasonRevoked, keyID), ""
	}
	var owner *user_model.User
	if err == nil {
		owner, err = signer(ctx, rec.OwnerID)
	}
	if err != nil {
		log.Error("sigstate: key %s: %v", keyID, err)
		return refused(v, reasonRetrievalFailed, keyID), ""
	}
	return &asymkey_model.CommitVerification{
		CommittingUser: v.CommittingUser,
		Verified:       true,
		Reason:         owner.Name + " / " + keyID,
		SigningUser:    owner,
		SigningEmail:   rec.Email,
		SigningKey:     &asymkey_model.GPGKey{KeyID: keyID, PrimaryKeyID: rec.PrimaryKeyID, OwnerID: rec.OwnerID},
	}, rec.Fingerprint
}

// fingerprint of the stored key packet, 40 upper-case hex characters, or "".
func fingerprint(k *asymkey_model.GPGKey) string {
	raw, err := base64.StdEncoding.DecodeString(k.Content)
	if err != nil {
		return ""
	}
	p, err := packet.NewReader(strings.NewReader(string(raw))).Next()
	if pk, ok := p.(*packet.PublicKey); err == nil && ok {
		return strings.ToUpper(hex.EncodeToString(pk.Fingerprint))
	}
	return ""
}

func details(c *git.Commit, v *asymkey_model.CommitVerification, kind, recorded string) *sigdetail.Details {
	d := &sigdetail.Details{Type: kind, Fingerprint: recorded}
	if v.SigningUser != nil {
		d.Signer = v.SigningUser.Name
	}
	switch {
	case kind == sigdetail.TypeSSH:
		if v.SigningSSHKey != nil {
			d.Fingerprint = v.SigningSSHKey.Fingerprint
		}
	case d.Fingerprint != "":
	case v.Verified && v.SigningKey != nil:
		d.Fingerprint = fingerprint(v.SigningKey)
	default: // not verified: what the signature says about its issuer
		if sig, err := asymkey_model.ExtractSignature(c.Signature.Signature); err == nil {
			if len(sig.IssuerFingerprint) > 0 {
				d.Fingerprint = strings.ToUpper(hex.EncodeToString(sig.IssuerFingerprint))
			} else {
				d.Fingerprint = asymkey_model.TryGetKeyIDFromSignature(sig)
			}
		}
	}
	return d
}
