// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	stream_model "gitea.dev/models/slithub/stream"
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/egress"
	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	transport   http.RoundTripper
	streamQueue *queue.WorkerPoolQueue[int64]
	// shortcut: one node, so an in-process set keeps one batch in flight per receiver (C4 D1); a row lease if two nodes.
	inFlight sync.Map
)

func newTransport() http.RoundTripper {
	return egress.NewSecurityPolicy("siem", slithub_egress.DestSIEM).NewHTTPTransport()
}

// Init builds the shared transport, starts the unique queue and the ticker that feeds it (C4 section 4).
func Init() error {
	transport = newTransport()
	streamQueue = queue.CreateUniqueQueue(graceful.GetManager().ShutdownContext(), "slithub_audit_stream", handle)
	if streamQueue == nil {
		return errors.New("unable to create slithub_audit_stream queue")
	}
	go graceful.GetManager().RunWithCancel(streamQueue)
	go graceful.GetManager().RunWithShutdownContext(tick)
	return nil
}

// tick pushes the due receivers every stream.poll_seconds, read each tick, for the life of the process.
func tick(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(limit(registry.KeyStreamPollSeconds)) * time.Second):
		}
		ids, err := stream_model.DueIDs(ctx, time.Now().Unix())
		if err != nil {
			log.Error("slithub audit stream: due receivers: %v", err)
			continue
		}
		for _, id := range ids {
			if err := streamQueue.Push(id); err != nil && !errors.Is(err, queue.ErrAlreadyInQueue) {
				log.Error("slithub audit stream: queue receiver %d: %v", id, err)
			}
		}
	}
}

func handle(ids ...int64) []int64 {
	ctx := graceful.GetManager().ShutdownContext()
	for _, id := range ids {
		if _, busy := inFlight.LoadOrStore(id, true); busy {
			continue
		}
		if err := deliver(ctx, id); err != nil {
			log.Error("slithub audit stream: receiver %d: %v", id, err)
		}
		inFlight.Delete(id)
	}
	return nil
}

// deliver sends batches to one receiver until nothing is left, a delivery fails or the receiver is not due (C4 handler).
func deliver(ctx context.Context, id int64) error {
	for {
		more, err := deliverOnce(ctx, id)
		if err != nil || !more {
			return err
		}
	}
}

func inGroup(orgID, groupID int64) bool {
	return orgID == groupID || slices.Contains(grouptree.Ancestors(orgID), groupID)
}

// deliverOnce runs one pass of handler steps 1 to 7; true means call again.
func deliverOnce(ctx context.Context, id int64) (bool, error) {
	now := time.Now()
	// step 1
	r, err := stream_model.Load(ctx, id)
	if err != nil || r == nil || !r.Active || r.Paused || r.NextAttemptUnix > now.Unix() {
		return false, err
	}
	var org *organization.Organization
	if r.OwnerID != 0 {
		if org, err = organization.GetOrgByID(ctx, r.OwnerID); errors.Is(err, util.ErrNotExist) || user_model.IsErrUserNotExist(err) {
			return false, db.WithTx(ctx, func(ctx context.Context) error {
				r.Active, r.LastError = false, "group deleted"
				if err := stream_model.UpdateCols(ctx, r, "active", "last_error"); err != nil {
					return err
				}
				return slithub_audit.RecordTx(ctx, streamActor(), ActionUpdate, audit.ScopeSystem(),
					map[string]any{"id": r.ID, "active": true}, map[string]any{"id": r.ID, "active": false})
			})
		} else if err != nil {
			return false, err
		}
	}
	if paused, err := pauseIfOwnerLost(ctx, r, org); err != nil || paused {
		return false, err
	}

	// step 2
	rows, err := slithub_audit_model.ChainRowsAfter(ctx, r.CursorSeq, int(limit(registry.KeyStreamBatchMaxEvents)))
	if err != nil || len(rows) == 0 {
		return false, err
	}
	eventIDs := make([]int64, len(rows))
	for i, row := range rows {
		eventIDs[i] = row.EventID
	}
	events := map[int64]*audit_model.Event{}
	if err := db.GetEngine(ctx).In("id", eventIDs).Find(&events); err != nil {
		return false, err
	}
	cutoff := now.Add(-time.Duration(limit(registry.KeyStreamPauseBufferHours)) * time.Hour).Unix()
	skipped, newCursor := rows[0].Seq-r.CursorSeq-1, r.CursorSeq
	if skipped > 0 {
		newCursor = rows[0].Seq - 1
	}
	for _, row := range rows {
		e := events[row.EventID]
		if e != nil && int64(e.TimestampUnix) >= cutoff {
			break
		}
		skipped++
		newCursor = row.Seq
	}
	if skipped > 0 {
		return true, db.WithTx(ctx, func(ctx context.Context) error {
			if ok, err := stream_model.AdvanceCursor(ctx, r.ID, r.CursorSeq, map[string]any{"cursor_seq": newCursor}); err != nil || !ok {
				return err
			}
			return slithub_audit.RecordTx(ctx, streamActor(), ActionSkip, scopeOf(org),
				map[string]any{"id": r.ID, "cursor_seq": r.CursorSeq}, map[string]any{"id": r.ID, "cursor_seq": newCursor, "skipped": skipped})
		})
	}

	// step 3
	var repoIDs []int64
	for _, e := range events {
		if e.ScopeType == audit_model.ScopeRepository {
			repoIDs = append(repoIDs, e.ScopeID)
		}
	}
	repos := map[int64]*repo_model.Repository{}
	if r.OwnerID != 0 && len(repoIDs) > 0 {
		if repos, err = repo_model.GetRepositoriesMapByIDs(ctx, repoIDs); err != nil {
			return false, err
		}
	}
	actions := decodeActions(r.Actions)
	maxBytes := int(limit(registry.KeyStreamBatchMaxBytes))
	var elems [][]byte
	size, lastSeq := 1, r.CursorSeq
	for _, row := range rows {
		e := events[row.EventID]
		keep := e != nil && (len(actions) == 0 || slices.Contains(actions, string(e.Action)))
		if keep && r.OwnerID != 0 {
			switch e.ScopeType {
			case audit_model.ScopeOrganization:
				keep = inGroup(e.ScopeID, r.OwnerID)
			case audit_model.ScopeRepository:
				repo := repos[e.ScopeID]
				keep = repo != nil && inGroup(repo.OwnerID, r.OwnerID)
			default: // user and system scopes reach instance receivers only (C4 R3)
				keep = false
			}
		}
		if keep {
			b, err := json.Marshal(slithub_audit.ToV1(e, row))
			if err != nil {
				return false, err
			}
			if len(elems) > 0 && size+1+len(b) > maxBytes {
				break
			}
			elems = append(elems, b)
			size += len(b) + 1
		}
		lastSeq = row.Seq
	}

	// step 4
	if len(elems) == 0 {
		ok, err := stream_model.AdvanceCursor(ctx, r.ID, r.CursorSeq, map[string]any{"cursor_seq": lastSeq})
		return ok, err
	}

	// step 5
	body := append(append([]byte{'['}, bytes.Join(elems, []byte{','})...), ']')
	code, sendErr := send(ctx, r, lastSeq, body)
	if sendErr == nil {
		// step 6
		ok, err := stream_model.AdvanceCursor(ctx, r.ID, r.CursorSeq, map[string]any{
			"cursor_seq": lastSeq, "fail_count": 0, "next_attempt_unix": 0, "last_success_unix": time.Now().Unix(),
			"last_status_code": code, "delivered_events": r.DeliveredEvents + int64(len(elems)), "last_error": "",
		})
		return ok, err
	}
	// step 7
	return false, fail(ctx, r, code, sendErr)
}

// send POSTs one delivery with the C4 section 5 headers; it returns the status (0 without response) and the failure.
func send(ctx context.Context, r *stream_model.Receiver, lastSeq int64, body []byte) (int, error) {
	key, err := secret.DecryptSecret(setting.SecretKey, r.SecretEncrypted)
	if err != nil {
		return 0, fmt.Errorf("decrypt signing secret: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("invalid receiver URL")
	}
	first := r.CursorSeq + 1
	delivery := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%d", r.ID, first, lastSeq)))
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "slithub-audit-stream/1")
	req.Header.Set("X-Slithub-Schema-Version", strconv.Itoa(slithub_audit_model.SchemaVersion))
	req.Header.Set("X-Slithub-Receiver", strconv.FormatInt(r.ID, 10))
	req.Header.Set("X-Slithub-Delivery", hex.EncodeToString(delivery[:]))
	req.Header.Set("X-Slithub-First-Seq", strconv.FormatInt(first, 10))
	req.Header.Set("X-Slithub-Last-Seq", strconv.FormatInt(lastSeq, 10))
	req.Header.Set("X-Slithub-Attempt", strconv.Itoa(r.FailCount+1))
	req.Header.Set("X-Slithub-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Slithub-Signature", Sign([]byte(key), ts, body))

	client := &http.Client{
		Timeout:   time.Duration(limit(registry.KeyStreamTimeoutSeconds)) * time.Second,
		Transport: transport,
		// a redirect is a failed delivery, never followed to another host (X8-04)
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the error text never carries the URL
		}
		return 0, err
	}
	resp.Body.Close() // the body is never read beyond the status
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// retryDelay is min(base x 2^(failCount-1), max) seconds (C4 D5).
func retryDelay(failCount int) int64 {
	d, maxD := limit(registry.KeyStreamRetryBaseSeconds), limit(registry.KeyStreamRetryMaxSeconds)
	for i := 1; i < failCount && d < maxD; i++ {
		d *= 2
	}
	return min(d, maxD)
}

// fail records a failed delivery and pauses the receiver after stream.pause_after_failures (C4 D5, D6).
func fail(ctx context.Context, r *stream_model.Receiver, code int, sendErr error) error {
	now := time.Now().Unix()
	r.FailCount++
	r.NextAttemptUnix = now + retryDelay(r.FailCount)
	full := sendErr.Error()
	r.LastFailureUnix, r.LastStatusCode, r.LastError = now, code, full
	if r.OwnerID != 0 && isDialError(sendErr) {
		r.LastError = egressDeniedText // group owners never see an address class (X8-13); the notice keeps the detail
	}
	cols := []string{"fail_count", "next_attempt_unix", "last_failure_unix", "last_status_code", "last_error"}
	if int64(r.FailCount) < limit(registry.KeyStreamPauseAfterFailures) {
		return stream_model.UpdateCols(ctx, r, cols...)
	}
	r.Paused = true
	scope := audit.ScopeSystem()
	if r.OwnerID != 0 {
		scope = audit.ScopeFromUserID(ctx, r.OwnerID)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := stream_model.UpdateCols(ctx, r, append(cols, "paused")...); err != nil {
			return err
		}
		if err := slithub_audit.RecordTx(ctx, streamActor(), ActionPause, scope, nil,
			map[string]any{"id": r.ID, "fail_count": r.FailCount, "last_error": r.LastError}); err != nil {
			return err
		}
		return system_model.CreateNotice(ctx, system_model.NoticeTask, "audit stream %d paused after %d failed deliveries: %s", r.ID, r.FailCount, full)
	})
}

// egressDeniedText is the last_error of a group receiver whose delivery the egress rules or a dial refused.
const egressDeniedText = "egress denied (rule egress)"

// ruleStreamOwnerText is the last_error of a receiver paused because its creator lost the role (A-83).
const ruleStreamOwnerText = "rule stream_owner: the creator of this receiver is no longer an owner of its scope"

// isDialError: an egress policy denial or a failed dial are one class (X8-13).
func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.Is(err, policy.ErrDenied) || (errors.As(err, &opErr) && opErr.Op == "dial")
}

// creatorHoldsRole: the creator still exists and owns the group (F5 D8), or is a site administrator for an
// instance receiver; created_by 0 never holds (A-83).
func creatorHoldsRole(ctx context.Context, r *stream_model.Receiver, org *organization.Organization) (bool, error) {
	if r.CreatedBy <= 0 {
		return false, nil
	}
	creator, err := user_model.GetUserByID(ctx, r.CreatedBy)
	if user_model.IsErrUserNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if org == nil {
		return creator.IsAdmin, nil
	}
	return grouprole.IsOwner(ctx, creator, org.ID)
}

// pauseIfOwnerLost pauses the receiver once per batch when its creator lost the role (X8-31, A-83).
func pauseIfOwnerLost(ctx context.Context, r *stream_model.Receiver, org *organization.Organization) (bool, error) {
	ok, err := creatorHoldsRole(ctx, r, org)
	if err != nil || ok {
		return false, err
	}
	return true, db.WithTx(ctx, func(ctx context.Context) error {
		r.Paused, r.LastError = true, ruleStreamOwnerText
		if err := stream_model.UpdateCols(ctx, r, "paused", "last_error"); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, streamActor(), ActionPause, scopeOf(org), nil,
			map[string]any{"id": r.ID, "last_error": r.LastError})
	})
}
