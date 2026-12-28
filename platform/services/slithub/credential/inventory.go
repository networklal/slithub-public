// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/csvcell"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	slithub_token "gitea.dev/services/slithub/token"
)

// Audit actions of the credential inventory (contract S22 section 4, R7).
var (
	ActionCredentialExport     = audit_model.Define("credential_export", "Exported the credential inventory.")
	ActionSSHKeyDelete         = audit_model.Define("ssh_key_delete", "Deleted SSH key {fingerprint} of user {scope}.")
	ActionCredentialBulkQueue  = audit_model.Define("credential_bulk_queue", "Queued a bulk deletion of credentials.")
	ActionCredentialBulkDelete = audit_model.Define("credential_bulk_delete", "Deleted {count} credentials in bulk.")
)

const tplCredentialRevoked = "mail/slithub/credential_revoked"

// CSVHeader is the column order of the inventory export (contract S22 section 2).
var CSVHeader = []string{
	"type", "credential_id", "owner", "name", "scopes", "fingerprint", "client_id", "token_hash",
	"created_at", "last_used_at", "expires_at", "revoked_at", "org_authorizations",
}

func requireAdmin(doer *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrorWrap(util.ErrPermissionDenied, "credential: rule admin: only administrators may manage the credential inventory")
	}
	return nil
}

// Counts returns the exact count per credential type and the display cap credential.count_cap (BR-IAM-06-027 #1).
func Counts(ctx context.Context, doer *user_model.User) (map[string]int64, int64, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, 0, err
	}
	counts, err := slithub_credential_model.CountInventory(ctx)
	if err != nil {
		return nil, 0, err
	}
	return counts, registry.Int(registry.KeyCredentialCountCap, instance), nil
}

// ListOptions filters the inventory: one type, optionally one owner by user name.
type ListOptions struct {
	Type  string
	Owner string
	db.ListOptions
}

func ownerID(ctx context.Context, name string) (int64, error) {
	if name == "" {
		return 0, nil
	}
	u, err := user_model.GetUserByName(ctx, name)
	if user_model.IsErrUserNotExist(err) {
		return 0, util.NewNotExistErrorf("owner: user does not exist")
	}
	if err != nil {
		return 0, err
	}
	return u.ID, nil
}

// List returns one page of the credentials of opts.Type (BR-IAM-06-027 #1).
func List(ctx context.Context, doer *user_model.User, opts ListOptions) ([]*slithub_credential_model.InventoryRow, int64, error) {
	if err := requireAdmin(doer); err != nil {
		return nil, 0, err
	}
	if !slithub_credential_model.IsInventoryType(opts.Type) {
		return nil, 0, util.ErrorWrap(util.ErrUnprocessableContent, "type: rule enum: one of %s", strings.Join(slithub_credential_model.InventoryTypes, ", "))
	}
	owner, err := ownerID(ctx, opts.Owner)
	if err != nil {
		return nil, 0, err
	}
	return slithub_credential_model.ListInventory(ctx, opts.Type, owner, opts.ListOptions)
}

func csvTime(t timeutil.TimeStamp) string {
	if t == 0 {
		return ""
	}
	return t.AsTime().UTC().Format(time.RFC3339)
}

// WriteCSV records credential_export with the row count the inventory holds, then calls start (the caller's
// response headers) and writes the whole inventory as CSV to w (BR-IAM-06-027 #2, #3). An error before start leaves
// w untouched; a write error after it is logged and the recorded count stays. The stored salted token hash is
// written; never a token value, salt or last eight.
func WriteCSV(ctx context.Context, doer *user_model.User, w io.Writer, start func()) error {
	if err := requireAdmin(doer); err != nil {
		return err
	}
	counts, err := slithub_credential_model.CountInventory(ctx)
	if err != nil {
		return err
	}
	var n int64
	for _, typ := range slithub_credential_model.InventoryTypes {
		n += counts[typ]
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, ActionCredentialExport, audit.ScopeSystem(), nil, map[string]any{"rows": n}, nil)
	}); err != nil {
		return err
	}
	if start != nil {
		start()
	}
	cw := csv.NewWriter(w)
	writeErr := cw.Write(CSVHeader)
	for _, typ := range slithub_credential_model.InventoryTypes {
		if writeErr != nil {
			break
		}
		writeErr = slithub_credential_model.IterateInventory(ctx, typ, func(r *slithub_credential_model.InventoryRow) error {
			return cw.Write([]string{
				r.Type, strconv.FormatInt(r.ID, 10), csvcell.Cell(r.OwnerName), csvcell.Cell(r.Name), csvcell.Cell(r.Scope), csvcell.Cell(r.Fingerprint),
				csvcell.Cell(r.ClientID), csvcell.Cell(r.TokenHash), csvTime(r.CreatedUnix), csvTime(r.LastUsedUnix), csvTime(r.ExpiresUnix),
				csvTime(r.RevokedUnix), "",
			})
		})
	}
	cw.Flush()
	if writeErr == nil {
		writeErr = cw.Error()
	}
	if writeErr != nil {
		// the header is out: the body ends here
		log.Error("slithub credential export: %v", writeErr)
	}
	return nil
}

// mailOwner reports whether the message to the owner was queued: mail service on, owner loaded and mailable and
// SendUser without error; every failure is logged.
func mailOwner(ctx context.Context, ownerID int64, subjectKey string, data map[string]any) bool {
	if setting.MailService == nil {
		return false
	}
	owner, err := user_model.GetUserByID(ctx, ownerID)
	if err != nil {
		log.Error("slithub credential mail: owner %d: %v", ownerID, err)
		return false
	}
	if !owner.IsMailable() {
		return false
	}
	data["DisplayName"] = owner.DisplayName()
	data["Time"] = time.Now().UTC().Format(time.RFC3339)
	if err := slithub_mail.SendUser(ctx, owner, tplCredentialRevoked, subjectKey, data); err != nil {
		log.Error("slithub credential mail of user %d: %v", ownerID, err)
		return false
	}
	return true
}

var errNotFound = util.NewNotExistErrorf("credential not found")

// Revoke revokes an access token (S15 kept record) or deletes a user SSH key from the inventory and mails the owner
// (BR-IAM-06-027 #4, #5 and the Requirement's SSH key delete). notified reports whether the owner's mail was queued.
// An administrator action whatever the owner is: a token is stored with reason admin (X10-15).
func Revoke(ctx context.Context, doer *user_model.User, typ string, id int64) (notified bool, err error) {
	if err := requireAdmin(doer); err != nil {
		return false, err
	}
	switch typ {
	case slithub_credential_model.TypeAccessToken, slithub_credential_model.TypeProjectToken, slithub_credential_model.TypeGroupToken:
		t, has, err := db.GetByID[auth_model.AccessToken](ctx, id)
		if err != nil {
			return false, err
		}
		if !has {
			return false, errNotFound
		}
		if err := slithub_token.RevokeFor(ctx, doer, t, slithub_credential_model.RevokeReasonAdmin); err != nil {
			return false, err
		}
		return mailOwner(ctx, t.UID, "slithub.mail.token_revoked", map[string]any{"Kind": "token", "Name": t.Name, "SubjectArg": t.Name}), nil
	case slithub_credential_model.TypeSSHKey:
		key, has, err := db.GetByID[asymkey_model.PublicKey](ctx, id)
		if err != nil {
			return false, err
		}
		if !has || key.Type != asymkey_model.KeyTypeUser {
			return false, errNotFound
		}
		err = db.WithTx(ctx, func(ctx context.Context) error {
			if _, err := db.DeleteByID[asymkey_model.PublicKey](ctx, key.ID); err != nil {
				return err
			}
			if _, err := db.DeleteByID[slithub_credential_model.KeyExpiry](ctx, key.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTxWith(ctx, doer, ActionSSHKeyDelete, audit.ScopeFromUserID(ctx, key.OwnerID),
				map[string]any{"key_id": key.ID, "name": key.Name, "fingerprint": key.Fingerprint}, nil,
				map[string]any{"fingerprint": key.Fingerprint})
		})
		if err != nil {
			return false, err
		}
		if err := asymkey_service.RewriteAllPublicKeys(ctx); err != nil {
			log.Error("slithub credential: rewrite authorized_keys: %v", err)
		}
		return mailOwner(ctx, key.OwnerID, "slithub.mail.key_deleted",
			map[string]any{"Kind": "ssh_key", "Name": key.Name, "Fingerprint": key.Fingerprint, "SubjectArg": key.Name}), nil
	}
	return false, util.ErrorWrap(util.ErrUnprocessableContent, "type: rule revocable: only access_token and ssh_key can be revoked from the inventory")
}

// BulkOptions selects the credentials of a bulk deletion: one owner or all users, one or both bulk types.
type BulkOptions struct {
	Owner    string
	Types    []string
	AllUsers bool
}

// BulkJob is one queued bulk deletion (comparable fields only, for the unique queue).
// tokenCandidates collects at most limit token IDs of the chosen token types of job.
func tokenCandidates(ctx context.Context, job BulkJob, owner int64, limit int) ([]int64, error) {
	types := job.TokenTypes
	if len(types) == 0 {
		types = []string{slithub_credential_model.TypeAccessToken}
	}
	var ids []int64
	for _, t := range types {
		if len(ids) >= limit {
			break
		}
		more, err := slithub_credential_model.BulkCandidates(ctx, t, owner, job.Cutoff, limit-len(ids))
		if err != nil {
			return nil, err
		}
		ids = append(ids, more...)
	}
	return ids, nil
}

type BulkJob struct {
	DoerID   int64
	OwnerID  int64
	Tokens   bool
	Keys     bool
	// TokenTypes are the chosen token types; empty with Tokens set means access_token (jobs queued before S26)
	TokenTypes []string
	AllUsers bool
	Cutoff   timeutil.TimeStamp
}

var bulkQueue *queue.WorkerPoolQueue[BulkJob]

// pushBulk queues a job; the tests replace it to run the handler in place.
var pushBulk = func(job BulkJob) error {
	if bulkQueue == nil {
		return errors.New("slithub_credential_bulk queue is not running")
	}
	return bulkQueue.Push(job)
}

// BulkDelete validates opts, records credential_bulk_queue and queues the deletion of the tokens and user SSH keys
// created before now (BR-IAM-06-030 #1, #2). Deploy keys and job tokens are never selected.
func BulkDelete(ctx context.Context, doer *user_model.User, opts BulkOptions) error {
	if err := requireAdmin(doer); err != nil {
		return err
	}
	if opts.Owner == "" && !opts.AllUsers {
		return util.ErrorWrap(util.ErrUnprocessableContent, "owner: rule required: name a user or set all_users")
	}
	if opts.Owner != "" && opts.AllUsers {
		return util.ErrorWrap(util.ErrUnprocessableContent, "all_users: rule exclusive: all_users cannot be combined with owner")
	}
	types := opts.Types
	if len(types) == 0 {
		types = slithub_credential_model.BulkTypes
	}
	for _, t := range types {
		if !slices.Contains(slithub_credential_model.BulkTypes, t) {
			return util.ErrorWrap(util.ErrUnprocessableContent, "types: rule bulk_types: only access_token and ssh_key can be deleted in bulk")
		}
	}
	owner, err := ownerID(ctx, opts.Owner)
	if err != nil {
		return err
	}
	job := BulkJob{
		DoerID: doer.ID, OwnerID: owner, AllUsers: opts.AllUsers, Cutoff: timeutil.TimeStampNow(),
		Keys: slices.Contains(types, slithub_credential_model.TypeSSHKey),
	}
	for _, t := range types {
		if slithub_credential_model.IsTokenType(t) {
			job.Tokens, job.TokenTypes = true, append(job.TokenTypes, t)
		}
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, ActionCredentialBulkQueue, bulkScope(ctx, owner), nil,
			map[string]any{"owner_id": owner, "types": types, "all_users": opts.AllUsers, "cutoff": int64(job.Cutoff)}, nil)
	})
	if err != nil {
		return err
	}
	return pushBulk(job)
}

func bulkScope(ctx context.Context, ownerID int64) audit_model.EntityRef {
	if ownerID > 0 {
		return audit.ScopeFromUserID(ctx, ownerID)
	}
	return audit.ScopeSystem()
}

// InitBulk starts the queue of bulk deletions (routers/init.go).
func InitBulk() error {
	bulkQueue = queue.CreateUniqueQueue(graceful.GetManager().ShutdownContext(), "slithub_credential_bulk", handleBulk)
	if bulkQueue == nil {
		return errors.New("unable to create slithub_credential_bulk queue")
	}
	go graceful.GetManager().RunWithCancel(bulkQueue)
	return nil
}

func handleBulk(items ...BulkJob) []BulkJob {
	ctx := graceful.GetManager().ShutdownContext()
	for _, job := range items {
		runBulk(ctx, job)
	}
	return nil
}

// runBulk deletes the job's credentials in batches of credential.bulk_batch_size, one transaction and one
// credential_bulk_delete event per batch; a batch error stops the job (rows already deleted stay deleted).
func runBulk(ctx context.Context, job BulkJob) {
	doer, err := user_model.GetUserByID(ctx, job.DoerID)
	if err != nil || !doer.IsAdmin {
		log.Error("slithub credential bulk: doer %d not an administrator: %v", job.DoerID, err)
		return
	}
	owner := job.OwnerID
	if job.AllUsers {
		owner = 0
	}
	keysDeleted := false
	for {
		limit := int(registry.Int(registry.KeyCredentialBulkBatchSize, instance))
		var tokenIDs, keyIDs []int64
		if job.Tokens {
			if tokenIDs, err = tokenCandidates(ctx, job, owner, limit); err != nil {
				log.Error("slithub credential bulk: token candidates: %v", err)
				break
			}
		}
		if job.Keys && len(tokenIDs) < limit {
			if keyIDs, err = slithub_credential_model.BulkCandidates(ctx, slithub_credential_model.TypeSSHKey, owner, job.Cutoff, limit-len(tokenIDs)); err != nil {
				log.Error("slithub credential bulk: key candidates: %v", err)
				break
			}
		}
		if len(tokenIDs) == 0 && len(keyIDs) == 0 {
			break
		}
		err = db.WithTx(ctx, func(ctx context.Context) error {
			if len(tokenIDs) > 0 {
				if err := db.DeleteByIDs[auth_model.AccessToken](ctx, tokenIDs...); err != nil {
					return err
				}
				if err := slithub_credential_model.DeleteTokenSideRows(ctx, tokenIDs); err != nil {
					return err
				}
			}
			if len(keyIDs) > 0 {
				if err := db.DeleteByIDs[asymkey_model.PublicKey](ctx, keyIDs...); err != nil {
					return err
				}
				// db.DeleteByIDs matches the column id; the expiry table is keyed by key_id
				if _, err := db.GetEngine(ctx).In("key_id", keyIDs).Delete(new(slithub_credential_model.KeyExpiry)); err != nil {
					return err
				}
			}
			return slithub_audit.RecordTxWith(ctx, doer, ActionCredentialBulkDelete, bulkScope(ctx, owner),
				map[string]any{"token_ids": tokenIDs, "ssh_key_ids": keyIDs}, nil, map[string]any{"count": len(tokenIDs) + len(keyIDs)})
		})
		if err != nil {
			log.Error("slithub credential bulk: batch: %v", err)
			break
		}
		keysDeleted = keysDeleted || len(keyIDs) > 0
	}
	if keysDeleted {
		if err := asymkey_service.RewriteAllPublicKeys(ctx); err != nil {
			log.Error("slithub credential bulk: rewrite authorized_keys: %v", err)
		}
	}
}
