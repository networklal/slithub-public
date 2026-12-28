// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages

import (
	"context"
	"fmt"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/slithub/sealed" // slithub: 0016
)

// GetOrCreateKeyPair gets the owner's key pair used to sign repository files,
// generating and storing it if it does not exist yet.
func GetOrCreateKeyPair(ctx context.Context, ownerID int64, settingKeyPriv, settingKeyPub string, generate func() (priv, pub string, err error)) (string, string, error) {
	priv, pub, err := getKeyPair(ctx, ownerID, settingKeyPriv, settingKeyPub)
	if err != nil || (priv != "" && pub != "") {
		return priv, pub, err
	}

	err = globallock.LockAndDo(ctx, fmt.Sprintf("pkg-keypair-%s-%d", settingKeyPriv, ownerID), func(ctx context.Context) error {
		priv, pub, err = getKeyPair(ctx, ownerID, settingKeyPriv, settingKeyPub) // re-read inside the lock, another request may have created it
		if err != nil || (priv != "" && pub != "") {
			return err
		}

		if priv, pub, err = generate(); err != nil {
			return err
		}

		enc, err := sealed.Seal(priv) // slithub: 0016
		if err != nil {               // slithub: 0016
			return err // slithub: 0016
		} // slithub: 0016
		if err := user_model.SetUserSetting(ctx, ownerID, settingKeyPriv, enc); err != nil { // slithub: 0016
			return err
		}
		return user_model.SetUserSetting(ctx, ownerID, settingKeyPub, pub)
	})
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func getKeyPair(ctx context.Context, ownerID int64, settingKeyPriv, settingKeyPub string) (string, string, error) {
	// GetUserSetting has no cache: a clear key cached before the upgrade must not come back // slithub: 0016
	stored, err := user_model.GetUserSetting(ctx, ownerID, settingKeyPriv) // slithub: 0016
	if err != nil {                                                        // slithub: 0016
		return "", "", err
	}
	priv, err := sealed.Open(stored) // slithub: 0016
	if err != nil {                  // an answer "" would replace the key pair and every client would refuse the repository // slithub: 0016
		return "", "", fmt.Errorf("package signing key of owner %d cannot be read, maybe SECRET_KEY is wrong: %w", ownerID, err) // slithub: 0016
	} // slithub: 0016

	pub, err := user_model.GetUserSetting(ctx, ownerID, settingKeyPub) // slithub: 0016
	if err != nil {                                                    // slithub: 0016
		return "", "", err
	}

	return priv, pub, nil
}
