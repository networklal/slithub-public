// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// X20b 20: a failed run never prunes the newest complete snapshot.
func TestFailedRunKeepsNewestCompleteSnapshot(t *testing.T) {
	vol := prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	setVolume(t, vol)
	require.NoError(t, SetConfig(ctx, admin, Input{KeepTime: ptr("1d")}))
	now := time.Now()
	older, newest, bare := snapshotName(now.Add(-96*time.Hour)), snapshotName(now.Add(-72*time.Hour)), snapshotName(now.Add(-48*time.Hour))
	dirs(t, vol, older, newest, bare)
	for _, n := range []string{older, newest} {
		require.NoError(t, os.WriteFile(filepath.Join(vol, n, "manifest.json"), []byte("{}"), 0o600))
	}
	defer test.MockVariableValue(&snapshotFn, func(context.Context, *backup_model.Run, string) error { return errors.New("damaged object") })()
	r, err := begin(ctx, admin, backup_model.TriggerConsole, now)
	require.NoError(t, err)
	execute(ctx, r, admin)
	assert.True(t, exists(vol, newest))
	assert.False(t, exists(vol, older))
	assert.False(t, exists(vol, bare), "a directory without a manifest is still removed")
}

// cancelOnFinish cancels once, when a run row is updated.
type cancelOnFinish struct{ cancel context.CancelFunc }

func (h *cancelOnFinish) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if h.cancel != nil && strings.HasPrefix(c.SQL, "UPDATE") && strings.Contains(c.SQL, "slithub_backup_run") {
		h.cancel()
		h.cancel = nil
	}
	return c.Ctx, nil
}

func (*cancelOnFinish) AfterProcess(*contexts.ContextHook) error { return nil }

// X20b 21: a signal that cancels the command's context still ends its run row.
func TestInterruptedRunCommandFreesSlot(t *testing.T) {
	prepare(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &cancelOnFinish{cancel: cancel}
	unittest.GetXORMEngine().AddHook(h)
	defer func() { h.cancel = nil }()
	require.NoError(t, RunCommand(ctx, filepath.Join(t.TempDir(), "b.zip"), &bytes.Buffer{}))
	require.Error(t, ctx.Err(), "control: the context was cancelled before the end write")
	_, has, err := backup_model.Running(t.Context())
	require.NoError(t, err)
	assert.False(t, has)
}
