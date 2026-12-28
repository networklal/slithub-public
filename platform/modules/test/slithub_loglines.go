// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package test

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitea.dev/modules/log"
)

// LogLines keeps every message of a logger, for tests that count lines (LogChecker only says that one appeared).
type LogLines struct {
	*log.EventWriterBaseImpl

	logger string
	mu     sync.Mutex
	lines  []string
}

func (l *LogLines) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-l.Queue:
			if !ok {
				return
			}
			l.mu.Lock()
			l.lines = append(l.lines, event.Origin.MsgSimpleText)
			l.mu.Unlock()
		}
	}
}

// NewLogLines starts collecting; cancel removes the writer.
func NewLogLines(logger string) (lines *LogLines, cancel func()) {
	name := logger + "-lines-" + strconv.FormatInt(checkerIndex.Add(1), 10)
	l := &LogLines{logger: logger}
	l.EventWriterBaseImpl = log.NewEventWriterBase(name, "test-log-lines", log.WriterMode{})
	log.GetManager().GetLogger(logger).AddWriters(l)
	return l, func() { _ = log.GetManager().GetLogger(logger).RemoveWriter(name) }
}

// Take logs a marker, waits for it and returns the lines before it that hold substr, so "no line" rests on the
// order of the log and not on a time. The collected lines are dropped.
func (l *LogLines) Take(substr string) []string {
	mark := "loglines-mark-" + strconv.FormatInt(checkerIndex.Add(1), 10)
	log.GetManager().GetLogger(l.logger).Log(0, &log.Event{Level: log.ERROR}, "%s", mark)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		for i, line := range l.lines {
			if !strings.Contains(line, mark) {
				continue
			}
			var out []string
			for _, before := range l.lines[:i] {
				if strings.Contains(before, substr) {
					out = append(out, before)
				}
			}
			l.lines = l.lines[i+1:]
			l.mu.Unlock()
			return out
		}
		l.mu.Unlock()
	}
	return []string{"the log mark did not arrive"}
}
