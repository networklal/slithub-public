// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"

	"gitea.dev/models/db"
)

// The cleaners of the expiry side tables (X4-29, A-52 c). models/auth imports this package, so the erasure model
// registers them (models/slithub/erasure/cleaner.go); they run before upstream deletes the tokens and keys
// (OnUserDelete precedes deleteUser).

// DeleteTokenExpiryRows deletes the expiry rows of userID's access tokens.
func DeleteTokenExpiryRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("token_id IN (SELECT id FROM access_token WHERE uid = ?)", userID).Delete(new(TokenExpiry))
}

// DeleteKeyExpiryRows deletes the expiry rows of userID's SSH keys.
func DeleteKeyExpiryRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("key_id IN (SELECT id FROM public_key WHERE owner_id = ?)", userID).Delete(new(KeyExpiry))
}

// DeleteTokenRecordRows deletes the record rows of userID's access tokens (contract S15 section 3).
func DeleteTokenRecordRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("token_id IN (SELECT id FROM access_token WHERE uid = ?)", userID).Delete(new(TokenRecord))
}

// DeleteTokenUseRows deletes the source address rows of userID's access tokens.
func DeleteTokenUseRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("token_id IN (SELECT id FROM access_token WHERE uid = ?)", userID).Delete(new(TokenUse))
}
