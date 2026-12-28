// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sealed keeps credentials encrypted with SECRET_KEY in columns that upstream fills in clear.
package sealed

import (
	"errors"
	"strings"

	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
)

// Prefix marks a sealed value, so that the migration can run again and a query can count clear ones.
const Prefix = "slenc1:"

// Seal returns "" for "" and Prefix plus the encrypted value otherwise. It never lets a value through because it has
// the prefix already: a pasted foreign cipher text must not open.
func Seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := secret.EncryptSecret(setting.SecretKey, plain)
	if err != nil {
		return "", err
	}
	return Prefix + enc, nil
}

// Open returns "" for "" and the clear value of a sealed one. The prefix decides, not a trial decryption: the
// encryption has no authentication.
func Open(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	enc, ok := strings.CutPrefix(stored, Prefix)
	if !ok {
		return "", errors.New("the value is not sealed")
	}
	return secret.DecryptSecret(setting.SecretKey, enc)
}

// Load is Open for AfterLoad: a failure logs the column name only and answers "".
func Load(stored, column string) string {
	plain, err := Open(stored)
	if err != nil {
		log.Error("slithub sealed: %s cannot be read, maybe SECRET_KEY is wrong", column)
		return ""
	}
	return plain
}

// Store is for BeforeInsert and BeforeUpdate. It keeps the cipher text when it opens to plain, so a row read with a
// wrong SECRET_KEY (both "") keeps its value when saved again. It never stores the clear value.
func Store(stored *string, plain string) {
	if old, _ := Open(*stored); old == plain {
		return
	}
	v, err := Seal(plain)
	if err != nil {
		log.Error("slithub sealed: a value cannot be encrypted, the column stays unchanged")
		return
	}
	*stored = v
}
