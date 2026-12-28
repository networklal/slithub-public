// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	apps_model "gitea.dev/models/slithub/apps"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/golang-jwt/jwt/v5"
)

const (
	keyBits   = 2048             // RSA key size of app keys (a crypto width, A-50)
	jwtLeeway = 60 * time.Second // clock leeway of app JWTs (robustness, A-50)
)

// KeyAPI converts a key.
func KeyAPI(k *apps_model.Key) api.SlithubAppKey {
	return api.SlithubAppKey{ID: k.ID, Fingerprint: k.Fingerprint, Created: k.CreatedUnix.AsTime().UTC()}
}

// AddKey generates an RSA key for the app, stores its public half and returns the private key once (BR-API-04-007).
func AddKey(ctx context.Context, doer *user_model.User, appID int64) (*api.SlithubAppKeyCreated, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	app, err := managedApp(ctx, doer, appID)
	if err != nil {
		return nil, err
	}
	keys, err := apps_model.ListKeys(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	if max := registry.Int(registry.KeyAppsMaxKeys, instance); int64(len(keys)) >= max {
		return nil, refuse(http.StatusUnprocessableEntity, "keys", "max_keys", "at most %d keys per app (%s)", max, registry.KeyAppsMaxKeys)
	}
	priv, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	k := &apps_model.Key{
		AppID: app.ID, PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hex.EncodeToString(sum[:]), CreatedBy: doer.ID, CreatedUnix: timeutil.TimeStampNow(),
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, k); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppKeyCreate, scopeOfApp(ctx, app), nil,
			map[string]any{"app_id": app.ID, "key_id": k.ID, "fingerprint": k.Fingerprint}, map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	return &api.SlithubAppKeyCreated{SlithubAppKey: KeyAPI(k), PrivateKey: privPEM}, nil
}

// ListKeys lists the keys of an app for its managers.
func ListKeys(ctx context.Context, doer *user_model.User, appID int64) ([]api.SlithubAppKey, error) {
	app, err := managedApp(ctx, doer, appID)
	if err != nil {
		return nil, err
	}
	keys, err := apps_model.ListKeys(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	out := make([]api.SlithubAppKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, KeyAPI(k))
	}
	return out, nil
}

// DeleteKey deletes a key; the next JWT signed with it mints nothing (BR-API-04-007 #3).
func DeleteKey(ctx context.Context, doer *user_model.User, appID, keyID int64) error {
	if err := checkWriter(ctx, doer); err != nil {
		return err
	}
	app, err := managedApp(ctx, doer, appID)
	if err != nil {
		return err
	}
	k := &apps_model.Key{}
	if has, err := db.GetEngine(ctx).Where("id = ? AND app_id = ?", keyID, app.ID).Get(k); err != nil {
		return err
	} else if !has {
		return refuse(http.StatusNotFound, "key", "exists", "key not found")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).ID(k.ID).Delete(new(apps_model.Key)); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppKeyDelete, scopeOfApp(ctx, app),
			map[string]any{"app_id": app.ID, "key_id": k.ID, "fingerprint": k.Fingerprint}, nil, map[string]any{"app": app.Name})
	})
}

func jwtRefuse(rule, format string, args ...any) error {
	return refuse(http.StatusUnauthorized, "app jwt", rule, format, args...)
}

// verifyJWT returns the app whose stored key signed the JWT.
func verifyJWT(ctx context.Context, raw string) (*apps_model.App, error) {
	if raw == "" {
		return nil, jwtRefuse("required", "send the app JWT in X-App-Jwt")
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}), jwt.WithLeeway(jwtLeeway), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	unverified := &jwt.RegisteredClaims{}
	if _, _, err := parser.ParseUnverified(raw, unverified); err != nil {
		return nil, jwtRefuse("format", "the app JWT cannot be read")
	}
	appID, err := strconv.ParseInt(unverified.Issuer, 10, 64)
	if err != nil {
		return nil, jwtRefuse("issuer", "unknown app")
	}
	app, err := apps_model.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, jwtRefuse("issuer", "unknown app")
	}
	keys, err := apps_model.ListKeys(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		block, _ := pem.Decode([]byte(k.PublicKey))
		if block == nil {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			continue
		}
		claims := &jwt.RegisteredClaims{}
		_, err = parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return pub, nil })
		if errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			continue
		}
		if err != nil {
			return nil, jwtRefuse("claims", "%v", err)
		}
		if claims.IssuedAt == nil {
			return nil, jwtRefuse("claims", "iat is required")
		}
		if max := registry.Int(registry.KeyAppsJWTMaxSeconds, instance); claims.ExpiresAt.Unix()-claims.IssuedAt.Unix() > max {
			return nil, jwtRefuse("lifetime", "the app JWT may live at most %d seconds", max)
		}
		return app, nil
	}
	return nil, jwtRefuse("key", "the token is not signed by a key of the app")
}

// expiredToken selects the tokens past their expiry for deleteTokens.
func expiredToken(ctx context.Context) func(*apps_model.Token) (bool, error) {
	now := timeutil.TimeStampNow()
	return func(row *apps_model.Token) (bool, error) {
		exp := &slithub_credential_model.TokenExpiry{}
		has, err := db.GetEngine(ctx).Where("token_id = ?", row.TokenID).Get(exp)
		return err == nil && (!has || exp.ExpiresUnix <= now), err
	}
}

// deleteTokens deletes the installation's tokens that match (nil: all) with their side rows (X13-58 widened the
// filter from expired-only).
func deleteTokens(ctx context.Context, app *apps_model.App, inst *apps_model.Installation, match func(*apps_model.Token) (bool, error)) error {
	rows, err := apps_model.InstallationTokens(ctx, inst.ID)
	if err != nil {
		return err
	}
	e := db.GetEngine(ctx)
	for _, row := range rows {
		if match != nil {
			if ok, err := match(row); err != nil {
				return err
			} else if !ok {
				continue
			}
		}
		if err := auth_model.DeleteAccessTokenByID(ctx, row.TokenID, app.BotID); err != nil && !errors.Is(err, util.ErrNotExist) {
			return err
		}
		if err := slithub_credential_model.DeleteTokenExpiry(ctx, row.TokenID); err != nil {
			return err
		}
		for _, bean := range []any{new(tokenscope.RestrictionRepo), new(tokenscope.Restriction), new(apps_model.Token)} {
			if _, err := e.Where("token_id = ?", row.TokenID).Delete(bean); err != nil {
				return err
			}
		}
	}
	return nil
}

// tokenMinutes is the installation-token lifetime, capped at the entry's Max, so a value stored above 60 before the
// cap was lowered reads as 60 (X13-57).
func tokenMinutes() int64 {
	v := registry.Int(registry.KeyAppsTokenMinutes, instance)
	if e, ok := registry.Lookup(registry.KeyAppsTokenMinutes); ok {
		v = min(v, e.Max)
	}
	return v
}

func randomHex() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Mint verifies the app JWT and mints a one-hour installation token narrowed to chosen repositories and permissions
// (BR-API-04-007 #1, #2, Requirement). The bot is the actor; there is no human doer.
func Mint(ctx context.Context, raw string, installationID int64, opts api.CreateSlithubAppTokenOption) (*api.SlithubAppToken, error) {
	app, err := verifyJWT(ctx, raw)
	if err != nil {
		return nil, err
	}
	inst, err := apps_model.GetInstallation(ctx, installationID)
	if err != nil {
		return nil, err
	}
	if inst == nil || inst.AppID != app.ID {
		return nil, refuse(http.StatusNotFound, "installation", "exists", "installation not found")
	}
	if _, err := slithub_ratelimit.Hit("app_mint_installation", "i:"+strconv.FormatInt(inst.ID, 10)); err != nil {
		return nil, err // *ratelimit.RefusedError: 429 with Retry-After (X13-29)
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if err != nil {
		return nil, err
	}
	live, err := liveRepos(ctx, inst)
	if err != nil {
		return nil, err
	}
	var acc Account
	if inst.Target != apps_model.TargetInstance {
		if acc.User, err = user_model.GetUserByID(ctx, inst.AccountID); err != nil {
			return nil, err
		}
	}
	installed := map[int64]*repo_model.Repository{}
	for _, r := range live {
		installed[r.repo.ID] = r.repo
	}
	chosen := []*repo_model.Repository{}
	for _, n := range opts.Repositories {
		repo, err := resolveRepo(ctx, nil, acc, n)
		if err != nil {
			if e, ok := AsError(err); ok && e.Status == http.StatusUnprocessableEntity && acc.User == nil {
				return nil, err // the owner/name format rule of an instance installation
			}
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "subset", "%s is not in the installation", n)
		}
		if installed[repo.ID] == nil {
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "subset", "%s is not in the installation", n)
		}
		chosen = append(chosen, repo)
	}
	if len(chosen) == 0 {
		for _, r := range live {
			if inst.Target == apps_model.TargetInstance && r.repo.OwnerID != live[0].repo.OwnerID {
				return nil, refuse(http.StatusUnprocessableEntity, "repositories", "required", "a token of an instance installation over several owners names repositories of one owner")
			}
			chosen = append(chosen, r.repo)
		}
	}
	if len(chosen) == 0 {
		return nil, refuse(http.StatusUnprocessableEntity, "repositories", "required", "the installation has no repositories")
	}
	restriction := &tokenscope.Restriction{OwnerID: chosen[0].OwnerID, CreatedBy: bot.ID}
	for _, r := range chosen {
		if r.OwnerID != chosen[0].OwnerID {
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "owner", "a token of an instance installation covers repositories of one owner")
		}
		restriction.RepoIDs = append(restriction.RepoIDs, r.ID)
	}
	active := apps_model.DecodePermissions(inst.Permissions)
	perms := active
	if len(opts.Permissions) > 0 {
		perms = apps_model.Permissions{}
		if lvl, ok := active[resMetadata]; ok {
			perms[resMetadata] = lvl
		}
		for _, r := range sortedKeys(opts.Permissions) {
			lvl := opts.Permissions[r]
			if rank(lvl) == 0 || rank(lvl) > rank(active[r]) {
				return nil, refuse(http.StatusUnprocessableEntity, "permissions", "subset", "%s exceeds the installation's permission", r)
			}
			perms[r] = lvl
		}
	}
	if rank(perms["pull_requests"]) > rank(perms["contents"]) {
		return nil, refuse(http.StatusUnprocessableEntity, "permissions", "pull_requests", "pull_requests cannot exceed contents")
	}
	suffix, err := randomHex()
	if err != nil {
		return nil, err
	}
	t := &auth_model.AccessToken{UID: bot.ID, Name: fmt.Sprintf("installation-%d-%s", inst.ID, suffix), Scope: auth_model.AccessTokenScope(Scope(perms))}
	t.Type = "installation" // slithub: BR-IAM-05-001
	expires := time.Now().Add(time.Duration(tokenMinutes()) * time.Minute)
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := deleteTokens(ctx, app, inst, expiredToken(ctx)); err != nil {
			return err
		}
		if err := auth_model.NewAccessToken(ctx, t); err != nil {
			return err
		}
		if err := db.Insert(ctx, &slithub_credential_model.TokenExpiry{TokenID: t.ID, ExpiresUnix: timeutil.TimeStamp(expires.Unix())}); err != nil {
			return err
		}
		restriction.TokenID = t.ID
		if err := tokenscope.SaveRestriction(ctx, restriction); err != nil {
			return err
		}
		if err := db.Insert(ctx, &apps_model.Token{TokenID: t.ID, InstallationID: inst.ID, Permissions: apps_model.Encode(perms), CreatedUnix: timeutil.TimeStampNow()}); err != nil {
			return err
		}
		repoIDs := []int64{}
		for _, r := range chosen {
			repoIDs = append(repoIDs, r.ID)
		}
		return slithub_audit.RecordTxWith(ctx, bot, ActionAppTokenCreate, scopeOfAccount(ctx, inst.Target, inst.AccountID), nil,
			map[string]any{"installation_id": inst.ID, "token_id": t.ID, "repo_ids": repoIDs, "permissions": perms, "expires_at": expires.UTC().Format(time.RFC3339)},
			map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	out := &api.SlithubAppToken{Token: t.Token, ExpiresAt: expires.UTC().Truncate(time.Second), Repositories: []string{}, Permissions: perms}
	for _, r := range chosen {
		out.Repositories = append(out.Repositories, r.FullName())
	}
	return out, nil
}
