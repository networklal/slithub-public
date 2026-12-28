// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sqllog holds the tests of contract X17g amendment B1 (A-282, SEC-X17g, BR-IAM-03-015): the slow query log
// and the optional SQL log keep the statement, its time and its level, but never a value bound to it.
package sqllog

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/gtprof"
	"gitea.dev/modules/log"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
	xormlog "xorm.io/xorm/log"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// Synthetic markers only: boundValue stands for an account name bound to a statement.
const (
	boundValue = "x17g-b1-bound-value"
	stmtMark   = "x17g_b1_stmt"
	sessionID  = "x17g-b1-session"
	endMark    = "x17g-b1-end"
)

// timing matches the execution time at the end of a line, as time.Duration prints it below one minute.
var timing = regexp.MustCompile(` - [0-9][0-9.]*(ns|\x{b5}s|us|ms|s)$`)

// fact is what a test needs to know about one log line. The text itself is never kept or printed.
type fact struct {
	level     log.Level
	slow      bool // the line of the slow query hook
	sql       bool // the line of the optional SQL log
	stmt      bool // it holds the statement
	value     bool // it holds the bound value
	session   bool // it holds the session part
	timing    bool // it ends with an execution time
	threshold bool // it ends with the threshold of the slow query hook as the execution time
}

// recorder is a log writer that keeps the facts of each line until the end mark arrives.
type recorder struct {
	*log.EventWriterBaseImpl
	mu    sync.Mutex
	facts []fact
	ended chan struct{}
	once  sync.Once
}

func (r *recorder) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-r.Queue:
			if !ok {
				return
			}
			r.note(ev.Origin)
		}
	}
}

func (r *recorder) note(ev *log.Event) {
	msg := ev.MsgSimpleText
	if msg == endMark {
		r.once.Do(func() { close(r.ended) })
		return
	}
	f := fact{
		level:     ev.Level,
		slow:      strings.HasPrefix(msg, "[Slow SQL Query]"),
		sql:       strings.HasPrefix(msg, "[SQL]"),
		stmt:      strings.Contains(msg, stmtMark),
		value:     strings.Contains(msg, boundValue),
		session:   strings.Contains(msg, "["+sessionID+"]"),
		timing:    timing.MatchString(msg),
		threshold: strings.HasSuffix(msg, " - 250ms"),
	}
	r.mu.Lock()
	r.facts = append(r.facts, f)
	r.mu.Unlock()
}

// record runs action with a recorder on the logger name and answers the facts of the lines it wrote.
func record(t *testing.T, name string, action func()) []fact {
	t.Helper()
	logger := log.GetManager().GetLogger(name)
	writer := name + "-x17g-b1-recorder"
	r := &recorder{ended: make(chan struct{})}
	r.EventWriterBaseImpl = log.NewEventWriterBase(writer, "x17g-b1-recorder", log.WriterMode{})
	logger.AddWriters(r)
	defer func() { _ = logger.RemoveWriter(writer) }()
	action()
	logger.Error(endMark)
	select {
	case <-r.ended:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the end mark of the log did not arrive")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.facts)
}

func only(facts []fact, keep func(fact) bool) []fact {
	var out []fact
	for _, f := range facts {
		if keep(f) {
			out = append(out, f)
		}
	}
	return out
}

// TestSlowQueryHookOmitsBoundValues (A-282, contract X17g B1): the slow query hook of models/db, with the span its own
// BeforeProcess starts, logs a statement from the threshold on with its time at WARN, without the bound values, and
// leaves the values of the statement alone.
func TestSlowQueryHookOmitsBoundValues(t *testing.T) {
	const name = "x17g-b1-slow"
	hook := &db.EngineHook{Threshold: 250 * time.Millisecond, Logger: log.GetLogger(name)}
	run := func(elapsed time.Duration) []fact {
		return record(t, name, func() {
			args := []any{boundValue, int64(7)}
			c := &contexts.ContextHook{Ctx: t.Context(), SQL: "UPDATE user SET lower_name = ? WHERE id = ? -- " + stmtMark, Args: args}
			ctx, err := hook.BeforeProcess(c)
			require.NoError(t, err)
			require.NotNil(t, gtprof.GetContextSpan(ctx), "BeforeProcess starts the span that AfterProcess ends")
			c.Ctx, c.ExecuteTime = ctx, elapsed
			require.NoError(t, hook.AfterProcess(c))
			assert.True(t, slices.Equal([]any{boundValue, int64(7)}, c.Args), "the hook leaves the bound values of the statement alone")
		})
	}

	assert.Empty(t, only(run(hook.Threshold-time.Nanosecond), func(f fact) bool { return f.slow }), "below the threshold: no line")

	at := only(run(hook.Threshold), func(f fact) bool { return f.slow })
	require.Len(t, at, 1, "at the threshold: one line")
	assert.Equal(t, log.WARN, at[0].level, "at the threshold: the level stays WARN")
	assert.True(t, at[0].stmt, "at the threshold: the statement stays")
	assert.True(t, at[0].threshold, "at the threshold: the execution time stays")
	assert.False(t, at[0].value, "at the threshold: no bound value")

	above := only(run(time.Second), func(f fact) bool { return f.slow })
	require.Len(t, above, 1, "above the threshold: one line")
	assert.True(t, above[0].stmt && above[0].timing, "above the threshold: statement and time stay")
	assert.False(t, above[0].value, "above the threshold: no bound value")
}

// TestEngineLogsOmitBoundValues (A-282, contract X17g B1): on the real engine, with the slow query hook and the SQL log
// of models/db both active, a statement runs with its bound value, and neither log line holds that value. The SQL log
// keeps the statement, the execution time, the INFO level and the session part.
func TestEngineLogsOmitBoundValues(t *testing.T) {
	assert.Implements(t, (*xormlog.ContextLogger)(nil), db.NewXORMLogger(true), "Engine.SetLogger takes the bridge itself, not the adapter")

	e := db.GetXORMEngineForTesting()
	prev := e.Logger()
	hook := &db.EngineHook{Threshold: 0, Logger: log.GetLogger("xorm")}
	e.AddHook(hook)
	e.SetLogger(db.NewXORMLogger(true))
	e.ShowSQL(true)
	t.Cleanup(func() {
		hook.Threshold = time.Hour // xorm cannot remove a hook: this one stays silent for the rest of the package
		e.SetLogger(prev)
	})

	var got string
	facts := record(t, "xorm", func() {
		ctx := context.WithValue(t.Context(), xormlog.SessionIDKey, sessionID) //nolint:staticcheck // the key is the one xorm reads
		has, err := e.Context(ctx).SQL("SELECT CAST(? AS VARCHAR(64)) AS "+stmtMark, boundValue).Get(&got)
		require.NoError(t, err)
		require.True(t, has)
	})
	assert.True(t, got == boundValue, "the statement ran with its bound value")

	mine := only(facts, func(f fact) bool { return f.stmt })
	slow := only(mine, func(f fact) bool { return f.slow })
	require.Len(t, slow, 1, "the slow query hook logged the statement once")
	assert.Equal(t, log.WARN, slow[0].level)
	assert.True(t, slow[0].timing, "slow query log: the execution time stays")
	assert.False(t, slow[0].value, "slow query log: no bound value")

	sql := only(mine, func(f fact) bool { return f.sql })
	require.Len(t, sql, 1, "the SQL log logged the statement once")
	assert.Equal(t, log.INFO, sql[0].level)
	assert.True(t, sql[0].timing, "SQL log: the execution time stays")
	assert.True(t, sql[0].session, "SQL log: the session part stays")
	assert.False(t, sql[0].value, "SQL log: no bound value")
}
