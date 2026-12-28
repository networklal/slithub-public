// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: 0014

import "time"

// SlithubSetting is a registry entry resolved at one scope
type SlithubSetting struct {
	Name string `json:"name"`
	// enum: limit,switch,value
	Kind string `json:"kind"`
	// enum: int,bool,string
	Type        string `json:"type"`
	Unit        string `json:"unit"`
	Description string `json:"description"`
	// integer, boolean or string, per type
	Default       any    `json:"default"`
	DefaultSource string `json:"default_source"`
	Min           *int64 `json:"min"`
	Max           *int64 `json:"max"`
	// instance, org or repo
	Scopes   []string `json:"scopes"`
	Lockable bool     `json:"lockable"`
	Hard     bool     `json:"hard"`
	// enum: enforce,log_only
	Mode string `json:"mode"`
	// the scope the entry was resolved at
	Scope string `json:"scope"`
	// value stored at that scope, or null
	Current any `json:"current"`
	// effective value at that scope
	Value any `json:"value"`
	// enum: default,instance,org,repo
	Source string `json:"source"`
	Locked bool   `json:"locked"`
	// "", instance or org
	LockedAt string `json:"locked_at"`
	// user name of the row that gives value; "" when none or the caller is not a site administrator
	UpdatedBy string     `json:"updated_by"`
	UpdatedAt *time.Time `json:"updated_at"`
}

// SlithubSettingValueOption changes one registry value
type SlithubSettingValueOption struct {
	// integer, boolean or string, per the entry's type
	// required: true
	Value any `json:"value"`
}

// SlithubSettingsDocumentItem is one stored value in a settings document
type SlithubSettingsDocumentItem struct {
	// enum: instance,org,repo
	Scope string `json:"scope"`
	// organisation name (org scope only)
	Org string `json:"org,omitempty"`
	// "owner/name" (repo scope only)
	Repo   string `json:"repo,omitempty"`
	Key    string `json:"key"`
	Value  any    `json:"value"`
	Locked bool   `json:"locked"`
}

// SlithubSettingsDocument holds every stored registry value; apply replaces the stored values with it
type SlithubSettingsDocument struct {
	Version int `json:"version"`
	// ignored on apply
	ExportedAt time.Time                     `json:"exported_at"`
	Settings   []SlithubSettingsDocumentItem `json:"settings"`
}

// SlithubSettingState is a value and its lock
type SlithubSettingState struct {
	Value  any  `json:"value"`
	Locked bool `json:"locked"`
}

// SlithubSettingChange is one change an apply makes
type SlithubSettingChange struct {
	// enum: setting_set,setting_unset,setting_lock,setting_unlock
	Action string               `json:"action"`
	Scope  string               `json:"scope"`
	Org    string               `json:"org,omitempty"`
	Repo   string               `json:"repo,omitempty"`
	Key    string               `json:"key"`
	Before *SlithubSettingState `json:"before"`
	After  *SlithubSettingState `json:"after"`
}

// SlithubSettingsApplyResult lists the changes of an apply
type SlithubSettingsApplyResult struct {
	DryRun  bool                   `json:"dry_run"`
	Changes []SlithubSettingChange `json:"changes"`
}
