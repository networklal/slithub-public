// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	backup_model "gitea.dev/models/slithub/backup"
	obs_model "gitea.dev/models/slithub/obs"
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/translation"
	"gitea.dev/services/audit"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/prometheus/client_golang/prometheus"
)

// tickPoll is how often the loop compares the time since the last evaluation with alert.eval_interval_seconds, so a
// changed interval applies within a second (internal robustness constant, A-50).
const tickPoll = time.Second

var (
	// ErrNotFound answers a caller who is not a site administrator (404).
	ErrNotFound = errors.New("not found")
	// ErrInvalidState is a state filter other than firing or resolved (422).
	ErrInvalidState = errors.New("rule state: state is firing or resolved")
)

// Rules are the nine alert rules of C5 4.5 and backup_overdue (BR-ADMIN-06-009).
var Rules = []string{"disk_low", "audit_write_failed", "audit_chain_broken", "ratelimit_surge", "egress_refused", "log_forward_failed", "erasure_failed", "queue_backlog", "outage_detected", "backup_overdue"}

// counter families whose increase per evaluation a rule compares with its entry.
var deltaRules = []struct{ rule, family, key string }{
	{"audit_write_failed", "slithub_audit_write_failures_total", "alert.audit_failures_max"},
	{"ratelimit_surge", "slithub_ratelimit_rejected_total", "alert.ratelimit_rejections_max"},
	{"egress_refused", "slithub_egress_refused_total", "alert.egress_refusals_max"},
	{"log_forward_failed", "slithub_log_write_errors_total", "alert.log_write_errors_max"},
	{"erasure_failed", "slithub_erasure_runs_total", "alert.erasure_failures_max"},
}

// evaluator holds the in-memory state between evaluations.
type evaluator struct {
	mu            sync.Mutex
	last          map[string]float64 // counter totals at the previous evaluation; nil before the baseline
	failedSpan    int64              // seconds of failed evaluations since the last good one (D28)
	pendingOutage int64              // heartbeat gap found at Init (D27)
	lastVerify    time.Time
	chainBroken   bool
	freeMiB       func() (int64, bool)
}

var eval = &evaluator{freeMiB: func() (int64, bool) { return freeMiB(setting.AppDataPath) }}

func obsActor() *user_model.User { return &user_model.User{ID: -1, Name: "(observability)"} }

// Init reads the heartbeat (D27) and starts the evaluation loop under the graceful manager (hook 11).
func Init(ctx context.Context) error {
	eval.readHeartbeat(ctx, time.Now())
	go graceful.GetManager().RunWithShutdownContext(run)
	return nil
}

func (ev *evaluator) readHeartbeat(ctx context.Context, now time.Time) {
	if hb, has, err := obs_model.GetCursor(ctx, obs_model.CursorHeartbeat); err != nil {
		log.Error("slithub obs: read heartbeat: %v", err)
	} else if gap := now.Unix() - hb; has && gap > limit("alert.outage_min_seconds") {
		ev.pendingOutage = gap
	}
}

func run(ctx context.Context) {
	last := time.Now()
	t := time.NewTicker(tickPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			interval := limit("alert.eval_interval_seconds")
			if now.Sub(last) < time.Duration(interval)*time.Second {
				continue
			}
			last = now
			if err := eval.tick(ctx, now); err != nil {
				eval.mu.Lock()
				eval.failedSpan += interval
				eval.mu.Unlock()
				log.Error("slithub obs: evaluation failed: %v", err)
			}
		}
	}
}

// counterTotals sums the counter families of deltaRules (erasures: outcome failed only).
func counterTotals() map[string]float64 {
	out := map[string]float64{}
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		log.Error("slithub obs: gather metrics: %v", err)
	}
	for _, mf := range mfs {
		for _, d := range deltaRules {
			if mf.GetName() != d.family {
				continue
			}
			for _, m := range mf.GetMetric() {
				failed := true
				if d.rule == "erasure_failed" {
					failed = false
					for _, l := range m.GetLabel() {
						failed = failed || (l.GetName() == "outcome" && l.GetValue() == "failed")
					}
				}
				if failed {
					out[d.family] += m.GetCounter().GetValue()
				}
			}
		}
	}
	return out
}

type outcome struct {
	rule             string
	holds            bool
	value, threshold int64
}

// tick runs the five steps of C5 4.5 once.
func (ev *evaluator) tick(ctx context.Context, now time.Time) error {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	logfmt.ApplyLevel(registry.String("logs.level", instance())) // step 1
	if err := exportAudit(ctx); err != nil {                     // step 2
		return err
	}
	maxQueue := 0 // step 3
	for _, q := range queue.GetManager().ManagedQueues() {
		n := q.GetQueueItemNumber()
		QueueItems.WithLabelValues(q.GetName()).Set(float64(n))
		maxQueue = max(maxQueue, n)
	}

	totals := counterTotals() // step 4
	first := ev.last == nil
	var outcomes []outcome
	for _, d := range deltaRules {
		delta, maxV := int64(totals[d.family]-ev.last[d.family]), limit(d.key)
		outcomes = append(outcomes, outcome{d.rule, !first && delta > maxV, delta, maxV})
	}
	diskMin := limit("alert.disk_free_min_mb")
	free, ok := ev.freeMiB()
	outcomes = append(outcomes, outcome{"disk_low", ok && diskMin > 0 && free < diskMin, free, diskMin})
	if hours := limit("alert.chain_verify_hours"); now.Sub(ev.lastVerify) >= time.Duration(hours)*time.Hour {
		rep, err := slithub_audit_model.Verify(ctx)
		if err != nil {
			return err
		}
		ev.lastVerify, ev.chainBroken = now, !rep.OK
		AuditChainOK.Set(map[bool]float64{true: 0, false: 1}[ev.chainBroken])
	}
	outcomes = append(outcomes, outcome{"audit_chain_broken", ev.chainBroken, map[bool]int64{true: 1, false: 0}[ev.chainBroken], 0})
	queueMax := limit("alert.queue_items_max")
	outcomes = append(outcomes, outcome{"queue_backlog", int64(maxQueue) > queueMax, int64(maxQueue), queueMax})
	backupMax := limit("alert.backup_max_hours")
	backupHours, err := backupAge(ctx, now, backupMax)
	if err != nil {
		return err
	}
	outcomes = append(outcomes, outcome{"backup_overdue", backupMax > 0 && backupHours >= backupMax, backupHours, backupMax})
	outageMin, outage := limit("alert.outage_min_seconds"), ev.pendingOutage
	if ev.failedSpan > outageMin {
		outage = max(outage, ev.failedSpan)
	}
	outcomes = append(outcomes, outcome{"outage_detected", outage > outageMin, outage, outageMin})

	var changed []transition
	for _, o := range outcomes {
		tr, err := apply(ctx, o, now)
		if err != nil {
			return err
		}
		if tr.kind != "" {
			changed = append(changed, tr)
		}
		AlertsFiring.WithLabelValues(o.rule).Set(map[bool]float64{true: 1, false: 0}[o.holds])
	}
	if err := obs_model.SetCursor(ctx, obs_model.CursorHeartbeat, now.Unix()); err != nil { // step 5
		return err
	}
	ev.last, ev.pendingOutage, ev.failedSpan = totals, 0, 0
	for _, tr := range changed {
		notify(ctx, tr)
	}
	return nil
}

// commandBackupWindow is how long a successful `gitea backup` keeps the backup rule active without a schedule.
const commandBackupWindow = 14 * 24 * time.Hour

// backupAge is the hours without a successful schedule or command backup, 0 while the rule is off: it needs a
// schedule, or a command success within the window.
func backupAge(ctx context.Context, now time.Time, maxHours int64) (int64, error) {
	if maxHours == 0 {
		return 0, nil
	}
	var since int64
	row := registry.Resolve(registry.KeyBackupSchedule, instance()).Current
	scheduled := row != nil && row.Value != ""
	if scheduled {
		since = row.UpdatedUnix // a new schedule gets its time too
	} else {
		command, err := backup_model.LastCommand(ctx)
		if err != nil || command <= now.Add(-commandBackupWindow).Unix() {
			return 0, err
		}
	}
	last, err := backup_model.LastUnattended(ctx)
	if err != nil {
		return 0, err
	}
	return (now.Unix() - max(last, since)) / 3600, nil
}

type transition struct {
	kind string // fired or resolved
	o    outcome
}

// apply moves one rule between firing and resolved in one transaction with its audit event.
func apply(ctx context.Context, o outcome, now time.Time) (transition, error) {
	tr := transition{o: o}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		a, err := obs_model.FiringAlert(ctx, o.rule)
		if err != nil {
			return err
		}
		after := map[string]any{"rule": o.rule, "value": o.value, "threshold": o.threshold}
		switch {
		case o.holds && a == nil:
			tr.kind = "fired"
			a = &obs_model.Alert{Rule: o.rule, State: obs_model.StateFiring, Value: o.value, Threshold: o.threshold, FiredUnix: now.Unix(), LastSeenUnix: now.Unix()}
			if err := obs_model.InsertAlert(ctx, a); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, obsActor(), ActionAlertFire, audit.ScopeSystem(), nil, after)
		case o.holds:
			a.Value, a.Threshold, a.LastSeenUnix = o.value, o.threshold, now.Unix()
			return obs_model.UpdateAlert(ctx, a, "value", "threshold", "last_seen_unix")
		case a != nil:
			tr.kind = "resolved"
			a.State, a.ResolvedUnix = obs_model.StateResolved, now.Unix()
			if err := obs_model.UpdateAlert(ctx, a, "state", "resolved_unix"); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, obsActor(), ActionAlertResolve, audit.ScopeSystem(), map[string]any{"rule": o.rule, "value": a.Value, "threshold": a.Threshold}, after)
		}
		return nil
	})
	if err != nil {
		tr.kind = ""
	}
	return tr, err
}

// alertText is the notice and mail text of a transition (locale en-US, the administrator language of the notices).
func alertText(tr transition) string {
	l := translation.NewLocale("en-US")
	return l.TrString("slithub.alert."+tr.kind, l.TrString("slithub.alert.rule_"+tr.o.rule), tr.o.value, tr.o.threshold)
}

// notify writes a notice per transition and, while egress.mailer_enabled is on, mails the site administrators.
func notify(ctx context.Context, tr transition) {
	text := alertText(tr)
	if err := system_model.CreateNotice(ctx, system_model.NoticeTask, "%s", text); err != nil {
		log.Error("slithub obs: notice: %v", err)
	}
	if !slithub_egress.DestMailer.On() {
		return
	}
	admins, _, err := user_model.SearchUsers(ctx, user_model.SearchUserOptions{
		Actor: &user_model.User{IsAdmin: true}, // slithub: BR-ADMIN-03-005
		Types: []user_model.UserType{user_model.UserTypeIndividual}, IsAdmin: optional.Some(true), IsActive: optional.Some(true), IsProhibitLogin: optional.Some(false),
		ListOptions: db.ListOptionsAll,
	})
	if err != nil {
		log.Error("slithub obs: alert recipients: %v", err)
		return
	}
	subject := translation.NewLocale("en-US").TrString("slithub.alert.mail_subject", tr.o.rule)
	var msgs []*sender_service.Message
	for _, u := range admins {
		if u.Email != "" {
			msgs = append(msgs, sender_service.NewMessage(u.Email, subject, text))
		}
	}
	if len(msgs) > 0 {
		mailer.SendAsync(msgs...)
	}
}

// exportAudit writes up to logs.audit_export_batch committed chain rows after the cursor to audit.log (D11).
func exportAudit(ctx context.Context) error {
	if !logfmt.Enabled("slithub_audit") {
		return nil
	}
	seq, _, err := obs_model.GetCursor(ctx, obs_model.CursorAuditStream)
	if err != nil {
		return err
	}
	rows, err := slithub_audit_model.ChainRowsAfter(ctx, seq, int(limit("logs.audit_export_batch")))
	if err != nil || len(rows) == 0 {
		return err
	}
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.EventID
	}
	events := map[int64]*audit_model.Event{}
	if err := db.GetEngine(ctx).In("id", ids).Find(&events); err != nil {
		return err
	}
	for _, r := range rows {
		if e := events[r.EventID]; e != nil {
			b, err := json.Marshal(slithub_audit.ToV1(e, r))
			if err != nil {
				return err
			}
			var f logfmt.Fields
			if err := json.Unmarshal(b, &f); err != nil {
				return err
			}
			// the event's metadata as recorded (S12 section 2: metadata.after.os_user, metadata.after.command)
			md, _ := f["metadata"].(map[string]any)
			if md == nil {
				md = map[string]any{}
			}
			for _, k := range []string{"before", "after"} {
				if v, ok := f[k]; ok && v != nil {
					md[k] = v
				}
			}
			if len(md) > 0 {
				f["metadata"] = md
			}
			logfmt.Write("slithub_audit", log.INFO, f)
		}
		seq = r.Seq
	}
	return obs_model.SetCursor(ctx, obs_model.CursorAuditStream, seq)
}

// ListAlerts returns a page of alert rows, newest first, for a site administrator (GET /api/v1/admin/alerts).
func ListAlerts(ctx context.Context, doer *user_model.User, state string, page, pageSize int) ([]*obs_model.Alert, int64, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, 0, ErrNotFound
	}
	if state != "" && state != obs_model.StateFiring && state != obs_model.StateResolved {
		return nil, 0, ErrInvalidState
	}
	rows, total, err := obs_model.ListAlerts(ctx, state, page, pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("list alerts: %w", err)
	}
	return rows, total, nil
}
