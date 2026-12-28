// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package bindcred seals the bind DN of an LDAP source with SECRET_KEY (contract S17 D1, A-92).
package bindcred

import (
	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
)

// Seal returns "" for "" and the value encrypted with SECRET_KEY otherwise.
func Seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return secret.EncryptSecret(setting.SecretKey, plain)
}

// Open returns fallback when enc is "" (a row written before migration 17), else the decrypted value;
// a decrypt error is logged without the value and answers "".
func Open(enc, fallback string) string {
	if enc == "" {
		return fallback
	}
	plain, err := secret.DecryptSecret(setting.SecretKey, enc)
	if err != nil {
		log.Error("Unable to decrypt bind DN for LDAP source, maybe SECRET_KEY is wrong")
		return ""
	}
	return plain
}
