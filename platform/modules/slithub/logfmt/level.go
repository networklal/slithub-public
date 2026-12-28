// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package logfmt

import (
	"sync/atomic"

	"gitea.dev/modules/log"
)

var (
	configuredLevel atomic.Int32 // [log] LEVEL, stored by hook 1
	overrideLevel   atomic.Int32 // logs.level override; UNDEFINED = none (D23)
)

// SetConfiguredLevel stores the global [log] LEVEL (hook 1).
func SetConfiguredLevel(l log.Level) { configuredLevel.Store(int32(l)) }

// LevelFor returns the override for a writer whose level equals the configured global level, else configured
// (shortcut: a writer that names the global level explicitly counts as inheriting it).
func LevelFor(configured log.Level) log.Level {
	if o := log.Level(overrideLevel.Load()); o != log.UNDEFINED && configured == log.Level(configuredLevel.Load()) {
		return o
	}
	return configured
}

// ApplyLevel stores the registry value of logs.level; "config" or "" removes the override.
func ApplyLevel(v string) {
	switch v {
	case "trace", "debug", "info", "warn", "error":
		overrideLevel.Store(int32(log.LevelFromString(v)))
	default:
		overrideLevel.Store(int32(log.UNDEFINED))
	}
}
