// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBackupFormWidths ties the binding tags of the settings form to the named widths (X16f 4.2).
func TestBackupFormWidths(t *testing.T) {
	typ := reflect.TypeFor[BackupSettingsForm]()
	for field, width := range map[string]int{"VolumePath": backupVolumeWidth, "Schedule": backupScheduleWidth, "KeepTime": backupKeepWidth} {
		f, ok := typ.FieldByName(field)
		if assert.True(t, ok, field) {
			assert.Equal(t, fmt.Sprintf("MaxSize(%d)", width), f.Tag.Get("binding"), field)
		}
	}
}
