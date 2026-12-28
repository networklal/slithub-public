// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"
	"fmt"
	"slices"
	"strings"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	secret_model "gitea.dev/models/secret"
	slithub_environment_model "gitea.dev/models/slithub/environment" // slithub: BR-PLANS-01-011
	actions_module "gitea.dev/modules/actions"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const mask = "***"

// MaskUnavailableText is the whole answer to a runner whose log batch cannot be masked; the detail goes to the error log (X9-03).
const MaskUnavailableText = "log mask unavailable"

// upstreamLogMaxDays is upstream's default [log.file] MAX_DAYS (modules/setting/log.go), not a slithub limit.
const upstreamLogMaxDays = 7

// cutHeadroom is one longest stored row plus the marker row, with margin (A-50 internal constant, A-80): a row is
// at most len(timeFormat)+1+MaxLineSize+1 bytes and the marker row under 128 bytes.
const cutHeadroom = int64(actions_module.MaxLineSize) + 256

// FilterLogRows masks every secret value of the task as *** and bounds the stored log at actions.max_log_size_mb
// (C6 4.6, A-80, D8): with T the limit minus cutHeadroom, the first row that takes the stored size above T is kept,
// one marker row names the rule, and the rest of the batch and every later row are not stored (cut is true). A task
// already above T stores nothing. Mask inputs that cannot be loaded return an error and no row (X8-18).
// shortcut: secrets decrypted per call; cache per task if log volume shows.
func FilterLogRows(ctx context.Context, task *actions_model.ActionTask, rows []*runnerv1.LogRow) ([]*runnerv1.LogRow, bool, error) {
	maxMB := registry.Int(registry.KeyActionsMaxLogSizeMB, instance())
	threshold := maxMB*mib - cutHeadroom
	if task.LogSize > threshold {
		return nil, true, nil
	}
	if len(rows) == 0 {
		return rows, false, nil
	}
	if err := task.LoadAttributes(ctx); err != nil {
		return nil, false, fmt.Errorf("load mask inputs of task %d: %w", task.ID, err)
	}
	secrets, err := secret_model.GetSecretsOfTask(ctx, task)
	if err != nil {
		return nil, false, fmt.Errorf("load mask inputs of task %d: %w", task.ID, err)
	}
	envValues, err := slithub_environment_model.MaskValuesOfJob(ctx, task.Job) // slithub: BR-PLANS-01-011
	if err != nil {                                                            // slithub: BR-PLANS-01-011
		return nil, false, fmt.Errorf("load mask inputs of task %d: %w", task.ID, err) // slithub: BR-PLANS-01-011
	} // slithub: BR-PLANS-01-011
	var values []string
	for _, v := range secrets {
		values = append(values, maskValues(v)...)
	}
	for _, v := range envValues { // slithub: BR-PLANS-01-011
		values = append(values, maskValues(v)...) // slithub: BR-PLANS-01-011
	} // slithub: BR-PLANS-01-011
	// longer values first, so a secret containing another is masked whole
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })

	size := task.LogSize
	out := make([]*runnerv1.LogRow, 0, len(rows))
	for _, r := range rows {
		content := r.Content
		for _, v := range values {
			content = strings.ReplaceAll(content, v, mask)
		}
		// shortcut: same cut as FormatLog, so the counted size is the written size and a row fits the ReadLogs buffer
		content = strings.ReplaceAll(content, "\n", `\n`)
		if len(content) > actions_module.MaxLineSize {
			content = content[:actions_module.MaxLineSize]
		}
		row := &runnerv1.LogRow{Time: r.Time, Content: content}
		out = append(out, row)
		size += int64(len(actions_module.FormatLog(row.Time.AsTime(), row.Content))) + 1 // the newline WriteLogs adds
		if size > threshold {
			out = append(out, &runnerv1.LogRow{Time: r.Time, Content: fmt.Sprintf("log cut at %d MiB (rule actions.max_log_size_mb)", maxMB)})
			return out, true, nil
		}
	}
	return out, false, nil
}

// maskValues is what to mask for one secret. A log row is one line, so a value of several lines is also masked line
// by line; lines under 4 characters are left, they would mask ordinary text. A one-line value is masked at any length.
func maskValues(v string) []string {
	multi := strings.ContainsAny(v, "\r\n") // before the trim: "token \n" must still mask "token"
	v = strings.TrimRight(v, "\r\n")
	if v == "" {
		return nil
	}
	values := []string{v}
	if multi {
		for _, line := range strings.FieldsFunc(v, func(r rune) bool { return r == '\r' || r == '\n' }) {
			if line = strings.Trim(line, " "); len(line) >= 4 {
				values = append(values, line)
			}
		}
	}
	return values
}

// FilterLogUpdate is the UpdateLog hook (X10-28): FilterLogRows on the trimmed rows; a load error is logged and
// answered Unavailable with MaskUnavailableText; a cut batch acks its dropped rows (CutAck).
func FilterLogUpdate(ctx context.Context, task *actions_model.ActionTask, rows []*runnerv1.LogRow, ack, index int64, n int) ([]*runnerv1.LogRow, int64, bool, error) {
	rows, cut, err := FilterLogRows(ctx, task, rows)
	if err != nil {
		log.Error("slithub runner: UpdateLog of task %d: %v", task.ID, err)
		return nil, ack, false, status.Error(codes.Unavailable, MaskUnavailableText)
	}
	if cut {
		ack = CutAck(ack, index, n)
	}
	return rows, ack, cut, nil
}

// FinalAck is the ack answered after the rows are written: at least the cut ack when the batch was cut.
func FinalAck(written, ack int64, cut bool) int64 {
	if cut {
		return max(written, ack)
	}
	return written
}

// CutAck is the ack of a cut batch: the dropped rows are acked too, so the runner never resends them (A-80).
func CutAck(ack, index int64, n int) int64 {
	return max(ack, index+int64(n))
}

// LogClass is one row of the log retention page (BR-PLANS-06-015 #5). Name and Retention are locale keys;
// Days is the argument of Retention.
type LogClass struct {
	Name, Storage, Retention string
	Days                     int64
}

// hasFileWriter reports whether a [log] MODE list names the file writer.
func hasFileWriter(modes string) bool {
	for m := range strings.SplitSeq(modes, ",") {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		mode := setting.ConfigSectionKeyString(setting.CfgProvider.Section("log."+m), "MODE")
		if m == "file" || mode == "file" {
			return true
		}
	}
	return false
}

func fileClass(name, modes, file string, days int64) LogClass {
	if !hasFileWriter(modes) {
		return LogClass{Name: name, Storage: "Container output", Retention: "slithub.logs.container_only"}
	}
	return LogClass{Name: name, Storage: "Log file " + file + " under the log root, rotated daily", Retention: "slithub.logs.kept_days", Days: days}
}

func keptDays(days int64) (string, int64) {
	if days <= 0 {
		return "slithub.logs.kept_forever", 0
	}
	return "slithub.logs.kept_days", days
}

// LogClasses lists every log class with its storage and retention, read at request time (BR-PLANS-06-015 #5).
func LogClasses(_ context.Context) []LogClass {
	sec := setting.CfgProvider.Section("log")
	mainModes := setting.ConfigSectionKeyString(sec, "MODE", "console")
	routerModes := setting.ConfigSectionKeyString(sec, "logger.router.MODE", ",")
	if strings.Trim(routerModes, ", ") == "" {
		routerModes = mainModes
	}
	accessModes := setting.ConfigSectionKeyString(sec, "logger.access.MODE", "")
	days := int64(setting.ConfigInheritedKey(setting.CfgProvider.Section("log.file"), "MAX_DAYS").MustInt(upstreamLogMaxDays))

	auditRet, auditDays := keptDays(registry.Int(registry.KeyAuditRetentionDays, instance()))
	jobRet, jobDays := "slithub.logs.kept_with_run", setting.Actions.RunRetentionDays
	if d := LogRetentionDays(); d > 0 {
		jobRet, jobDays = "slithub.logs.kept_days", d
	}
	artRet, artDays := keptDays(setting.Actions.ArtifactRetentionDays)
	return []LogClass{
		fileClass("slithub.logs.application", mainModes, "gitea.log", days),
		fileClass("slithub.logs.access", accessModes, "access.log", days),
		fileClass("slithub.logs.router", routerModes, "gitea.log", days),
		{Name: "slithub.logs.audit", Storage: "Database (audit events, hash-chained)", Retention: auditRet, Days: auditDays},
		{Name: "slithub.logs.job", Storage: "Actions log storage (database while running, then the actions_log store)", Retention: jobRet, Days: jobDays},
		{Name: "slithub.logs.artifacts", Storage: "Actions artifact storage", Retention: artRet, Days: artDays},
	}
}
