// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"time"

	backup_model "gitea.dev/models/slithub/backup"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"

	"github.com/robfig/cron/v3"
)

// Init marks the runs left running by a stopped process as failed (D15) and starts the schedule loop (D10).
func Init(ctx context.Context) error {
	if n, err := backup_model.MarkInterrupted(ctx, time.Now().Unix()); err != nil {
		log.Error("slithub backup: mark interrupted runs: %v", err)
	} else if n > 0 {
		log.Warn("slithub backup: %d run(s) marked failed: the process stopped during the run", n)
	}
	go graceful.GetManager().RunWithShutdownContext(loop)
	return nil
}

// nextRun is the next time of spec after from; zero when there is no schedule.
func nextRun(spec string, from time.Time) time.Time {
	if spec == "" {
		return time.Time{}
	}
	s, err := cron.ParseStandard(spec)
	if err != nil {
		return time.Time{}
	}
	return s.Next(from)
}

// loop reads backup.schedule every scheduleTick; a changed value restarts the count from now; missed runs are not
// caught up (D10).
func loop(ctx context.Context) {
	t := time.NewTicker(scheduleTick)
	defer t.Stop()
	spec := registry.String(registry.KeyBackupSchedule, instance)
	next := nextRun(spec, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if cur := registry.String(registry.KeyBackupSchedule, instance); cur != spec {
				spec, next = cur, nextRun(cur, now)
			}
			if next.IsZero() || now.Before(next) {
				continue
			}
			if _, err := Start(ctx, user_model.NewGhostUser(), backup_model.TriggerSchedule); err != nil && !IsSkipped(err) {
				log.Error("slithub backup: scheduled run: %v", err)
			}
			next = nextRun(spec, now)
		}
	}
}
