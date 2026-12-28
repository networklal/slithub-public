// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Credential types of the administrator inventory (contract S22 section 2, BR-IAM-06-027).
const (
	TypeAccessToken = "access_token"
	TypeSSHKey      = "ssh_key"
	TypeDeployKey   = "deploy_key"
	TypeGPGKey      = "gpg_key"
	TypeOAuth2App   = "oauth2_application"
	// project and group tokens are access tokens of the bots of slithub_resource_token (S22 section 7 Rule, S26)
	TypeProjectToken = "project_token"
	TypeGroupToken   = "group_token"
)

// InventoryTypes lists every inventory type in display and export order.
var InventoryTypes = []string{TypeAccessToken, TypeProjectToken, TypeGroupToken, TypeSSHKey, TypeDeployKey, TypeGPGKey, TypeOAuth2App}

// BulkTypes are the types an administrator bulk deletion removes (BR-IAM-06-030).
var BulkTypes = []string{TypeAccessToken, TypeProjectToken, TypeGroupToken, TypeSSHKey}

// TokenTypes are the inventory types stored in access_token.
var TokenTypes = []string{TypeAccessToken, TypeProjectToken, TypeGroupToken}

// IsTokenType reports whether typ is stored in access_token.
func IsTokenType(typ string) bool { return slices.Contains(TokenTypes, typ) }

// iterateChunk is the number of rows IterateInventory loads per query: an internal robustness constant that bounds
// memory during the CSV export; no operator sets it (A-50).
const iterateChunk = 500

// Upstream key types and access modes, repeated here because models/auth imports this package (S15 D1).
const (
	keyTypeUser     = 1
	accessModeRead  = 1
	accessModeWrite = 2
)

// InventoryRow is one credential of the inventory.
type InventoryRow struct {
	Type         string
	ID           int64
	OwnerID      int64
	OwnerName    string
	Name         string
	Scope        string
	Fingerprint  string
	ClientID     string
	TokenHash    string
	CreatedUnix  timeutil.TimeStamp
	LastUsedUnix timeutil.TimeStamp
	ExpiresUnix  timeutil.TimeStamp
	RevokedUnix  timeutil.TimeStamp
}

// IsInventoryType reports whether typ is one of InventoryTypes.
func IsInventoryType(typ string) bool {
	for _, t := range InventoryTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// source returns the table of typ and the condition that selects its credentials, optionally of one owner.
func source(typ string, ownerID int64) (string, builder.Cond) {
	cond := builder.NewCond()
	switch typ {
	case TypeAccessToken, TypeProjectToken, TypeGroupToken:
		// the table name is spelled here: this package cannot import models/slithub/tokenscope
		bots := builder.Select("user_id").From("slithub_resource_token")
		switch typ {
		case TypeProjectToken:
			cond = cond.And(builder.In("uid", bots.Where(builder.Eq{"kind": "project"})))
		case TypeGroupToken:
			cond = cond.And(builder.In("uid", bots.Where(builder.Eq{"kind": "group"})))
		default:
			cond = cond.And(builder.NotIn("uid", bots))
		}
		if ownerID > 0 {
			cond = cond.And(builder.Eq{"uid": ownerID})
		}
		return "access_token", cond
	case TypeSSHKey:
		cond = cond.And(builder.Eq{"type": keyTypeUser})
		if ownerID > 0 {
			cond = cond.And(builder.Eq{"owner_id": ownerID})
		}
		return "public_key", cond
	case TypeDeployKey:
		if ownerID > 0 {
			cond = cond.And(builder.In("repo_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": ownerID})))
		}
		return "deploy_key", cond
	case TypeGPGKey:
		// subkeys belong to their primary key
		cond = cond.And(builder.Eq{"primary_key_id": ""}.Or(builder.IsNull{"primary_key_id"}))
		if ownerID > 0 {
			cond = cond.And(builder.Eq{"owner_id": ownerID})
		}
		return "gpg_key", cond
	case TypeOAuth2App:
		if ownerID > 0 {
			cond = cond.And(builder.Eq{"uid": ownerID})
		}
		return "oauth2_application", cond
	}
	return "", nil
}

// CountInventory returns the exact number of credentials per type.
func CountInventory(ctx context.Context) (map[string]int64, error) {
	out := make(map[string]int64, len(InventoryTypes))
	for _, typ := range InventoryTypes {
		table, cond := source(typ, 0)
		n, err := db.GetEngine(ctx).Table(table).Where(cond).Count()
		if err != nil {
			return nil, err
		}
		out[typ] = n
	}
	return out, nil
}

// ListInventory returns one page of the credentials of typ, newest first; ownerID 0 lists every owner.
func ListInventory(ctx context.Context, typ string, ownerID int64, opts db.ListOptions) ([]*InventoryRow, int64, error) {
	table, cond := source(typ, ownerID)
	if table == "" {
		return nil, 0, nil
	}
	total, err := db.GetEngine(ctx).Table(table).Where(cond).Count()
	if err != nil {
		return nil, 0, err
	}
	var ids []int64
	sess := db.GetEngine(ctx).Table(table).Where(cond).Desc("id").Cols("id")
	if opts.PageSize > 0 {
		page := max(opts.Page, 1)
		sess = sess.Limit(opts.PageSize, (page-1)*opts.PageSize)
	}
	if err := sess.Find(&ids); err != nil {
		return nil, 0, err
	}
	rows, err := loadRows(ctx, typ, ids)
	return rows, total, err
}

// IterateInventory calls fn for every credential of typ in ascending ID order, loading iterateChunk rows at a time.
func IterateInventory(ctx context.Context, typ string, fn func(*InventoryRow) error) error {
	table, cond := source(typ, 0)
	if table == "" {
		return nil
	}
	var last int64
	for {
		var ids []int64
		if err := db.GetEngine(ctx).Table(table).Where(cond.And(builder.Gt{"id": last})).Asc("id").Limit(iterateChunk).Cols("id").Find(&ids); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		rows, err := loadRows(ctx, typ, ids)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if err := fn(r); err != nil {
				return err
			}
		}
		last = ids[len(ids)-1]
	}
}

// BulkCandidates returns at most limit IDs of typ (access_token or ssh_key) created at or before cutoff, optionally of
// one owner. Deploy keys (public_key.type 2) and principals (type 3) are never returned (BR-IAM-06-030 #2).
func BulkCandidates(ctx context.Context, typ string, ownerID int64, cutoff timeutil.TimeStamp, limit int) ([]int64, error) {
	if !IsTokenType(typ) && typ != TypeSSHKey {
		return nil, nil
	}
	table, cond := source(typ, ownerID)
	var ids []int64
	err := db.GetEngine(ctx).Table(table).Where(cond.And(builder.Lte{"created_unix": cutoff})).Asc("id").Limit(limit).Cols("id").Find(&ids)
	return ids, err
}

// DeleteTokenSideRows deletes the expiry, record and use rows of the given tokens.
func DeleteTokenSideRows(ctx context.Context, tokenIDs []int64) error {
	if len(tokenIDs) == 0 {
		return nil
	}
	for _, bean := range []any{new(TokenExpiry), new(TokenRecord), new(TokenUse)} {
		if _, err := db.GetEngine(ctx).In("token_id", tokenIDs).Delete(bean); err != nil {
			return err
		}
	}
	return nil
}

func modeScope(mode int) string {
	switch mode {
	case accessModeRead:
		return "read"
	case accessModeWrite:
		return "write"
	}
	return ""
}

// laterThan is the use time an upstream row records by refreshing updated_unix: set only when after created_unix.
func laterThan(updated, created timeutil.TimeStamp) timeutil.TimeStamp {
	if updated > created {
		return updated
	}
	return 0
}

// loadRows loads the rows of the given IDs of typ, in the order of ids.
func loadRows(ctx context.Context, typ string, ids []int64) ([]*InventoryRow, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	byID := make(map[int64]*InventoryRow, len(ids))
	e := db.GetEngine(ctx)
	switch typ {
	case TypeAccessToken, TypeProjectToken, TypeGroupToken:
		var list []struct {
			ID          int64
			UID         int64 `xorm:"uid"`
			Name        string
			Scope       string
			TokenHash   string
			CreatedUnix timeutil.TimeStamp
			UpdatedUnix timeutil.TimeStamp
		}
		if err := e.Table("access_token").In("id", ids).Cols("id", "uid", "name", "scope", "token_hash", "created_unix", "updated_unix").Find(&list); err != nil {
			return nil, err
		}
		states, err := TokenStates(ctx, ids)
		if err != nil {
			return nil, err
		}
		used, err := LastUsed(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, t := range list {
			r := &InventoryRow{
				Type: typ, ID: t.ID, OwnerID: t.UID, Name: t.Name, Scope: t.Scope, TokenHash: t.TokenHash,
				CreatedUnix: t.CreatedUnix, LastUsedUnix: laterThan(t.UpdatedUnix, t.CreatedUnix),
			}
			if r.LastUsedUnix == 0 {
				r.LastUsedUnix = used[t.ID]
			}
			if s, ok := states[t.ID]; ok {
				r.ExpiresUnix = timeutil.TimeStamp(s.ExpiresUnix)
				r.RevokedUnix = timeutil.TimeStamp(s.RevokedUnix)
			}
			byID[t.ID] = r
		}
	case TypeSSHKey:
		var list []struct {
			ID          int64
			OwnerID     int64
			Name        string
			Fingerprint string
			Mode        int
			CreatedUnix timeutil.TimeStamp
			UpdatedUnix timeutil.TimeStamp
		}
		if err := e.Table("public_key").In("id", ids).Cols("id", "owner_id", "name", "fingerprint", "mode", "created_unix", "updated_unix").Find(&list); err != nil {
			return nil, err
		}
		var exp []*KeyExpiry
		if err := e.In("key_id", ids).Find(&exp); err != nil {
			return nil, err
		}
		expires := make(map[int64]timeutil.TimeStamp, len(exp))
		for _, x := range exp {
			expires[x.KeyID] = x.ExpiresUnix
		}
		for _, k := range list {
			byID[k.ID] = &InventoryRow{
				Type: typ, ID: k.ID, OwnerID: k.OwnerID, Name: k.Name, Scope: modeScope(k.Mode), Fingerprint: k.Fingerprint,
				CreatedUnix: k.CreatedUnix, LastUsedUnix: laterThan(k.UpdatedUnix, k.CreatedUnix), ExpiresUnix: expires[k.ID],
			}
		}
	case TypeDeployKey:
		var list []struct {
			ID          int64
			RepoID      int64
			Name        string
			Fingerprint string
			Mode        int
			CreatedUnix timeutil.TimeStamp
			UpdatedUnix timeutil.TimeStamp
		}
		if err := e.Table("deploy_key").In("id", ids).Cols("id", "repo_id", "name", "fingerprint", "mode", "created_unix", "updated_unix").Find(&list); err != nil {
			return nil, err
		}
		repoIDs := make([]int64, 0, len(list))
		for _, k := range list {
			repoIDs = append(repoIDs, k.RepoID)
		}
		var repos []struct {
			ID        int64
			OwnerID   int64
			OwnerName string
			Name      string
		}
		if err := e.Table("repository").In("id", repoIDs).Cols("id", "owner_id", "owner_name", "name").Find(&repos); err != nil {
			return nil, err
		}
		type repoRef struct {
			ownerID  int64
			fullName string
		}
		refs := make(map[int64]repoRef, len(repos))
		for _, r := range repos {
			refs[r.ID] = repoRef{r.OwnerID, r.OwnerName + "/" + r.Name}
		}
		for _, k := range list {
			ref := refs[k.RepoID]
			byID[k.ID] = &InventoryRow{
				Type: typ, ID: k.ID, OwnerID: ref.ownerID, OwnerName: ref.fullName, Name: k.Name, Scope: modeScope(k.Mode),
				Fingerprint: k.Fingerprint, CreatedUnix: k.CreatedUnix, LastUsedUnix: laterThan(k.UpdatedUnix, k.CreatedUnix),
			}
		}
	case TypeGPGKey:
		var list []struct {
			ID                int64
			OwnerID           int64
			KeyID             string
			CreatedUnix       timeutil.TimeStamp
			ExpiredUnix       timeutil.TimeStamp
			CanSign           bool
			CanCertify        bool
			CanEncryptComms   bool
			CanEncryptStorage bool
		}
		if err := e.Table("gpg_key").In("id", ids).Cols("id", "owner_id", "key_id", "created_unix", "expired_unix",
			"can_sign", "can_certify", "can_encrypt_comms", "can_encrypt_storage").Find(&list); err != nil {
			return nil, err
		}
		for _, k := range list {
			var caps []string
			if k.CanSign {
				caps = append(caps, "sign")
			}
			if k.CanCertify {
				caps = append(caps, "certify")
			}
			if k.CanEncryptComms || k.CanEncryptStorage {
				caps = append(caps, "encrypt")
			}
			byID[k.ID] = &InventoryRow{
				Type: typ, ID: k.ID, OwnerID: k.OwnerID, Name: k.KeyID, Scope: strings.Join(caps, ","), Fingerprint: k.KeyID,
				CreatedUnix: k.CreatedUnix, ExpiresUnix: k.ExpiredUnix,
			}
		}
	case TypeOAuth2App:
		var list []struct {
			ID                 int64
			UID                int64 `xorm:"uid"`
			Name               string
			ClientID           string
			ConfidentialClient bool
			CreatedUnix        timeutil.TimeStamp
		}
		if err := e.Table("oauth2_application").In("id", ids).Cols("id", "uid", "name", "client_id", "confidential_client", "created_unix").Find(&list); err != nil {
			return nil, err
		}
		var grants []struct {
			ApplicationID int64
			UpdatedUnix   int64
		}
		if err := e.Table("oauth2_grant").In("application_id", ids).GroupBy("application_id").
			Select("application_id, MAX(updated_unix) AS updated_unix").Find(&grants); err != nil {
			return nil, err
		}
		used := make(map[int64]timeutil.TimeStamp, len(grants))
		for _, g := range grants {
			used[g.ApplicationID] = timeutil.TimeStamp(g.UpdatedUnix)
		}
		for _, a := range list {
			scope := "public"
			if a.ConfidentialClient {
				scope = "confidential"
			}
			byID[a.ID] = &InventoryRow{
				Type: typ, ID: a.ID, OwnerID: a.UID, Name: a.Name, Scope: scope, ClientID: a.ClientID,
				CreatedUnix: a.CreatedUnix, LastUsedUnix: used[a.ID],
			}
		}
	}
	if err := fillOwnerNames(ctx, byID); err != nil {
		return nil, err
	}
	out := make([]*InventoryRow, 0, len(ids))
	for _, id := range ids {
		if r, ok := byID[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

// fillOwnerNames sets OwnerName from the user table where it is not set yet; an owner 0 is the instance.
func fillOwnerNames(ctx context.Context, rows map[int64]*InventoryRow) error {
	var ownerIDs []int64
	for _, r := range rows {
		if r.OwnerName == "" && r.OwnerID > 0 {
			ownerIDs = append(ownerIDs, r.OwnerID)
		}
	}
	names := map[int64]string{}
	if len(ownerIDs) > 0 {
		var users []struct {
			ID   int64
			Name string
		}
		if err := db.GetEngine(ctx).Table("user").In("id", ownerIDs).Cols("id", "name").Find(&users); err != nil {
			return err
		}
		for _, u := range users {
			names[u.ID] = u.Name
		}
	}
	for _, r := range rows {
		if r.OwnerName != "" {
			continue
		}
		if r.OwnerID == 0 {
			r.OwnerName = "instance"
		} else {
			r.OwnerName = names[r.OwnerID]
		}
	}
	return nil
}
