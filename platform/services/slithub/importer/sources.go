// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package importer holds the import sources, their switches, the Bitbucket credential mapping, the import status and
// the completion mail (BR-MIG-01-001, -002, -013). It must not import services/task, which imports it.
package importer

import (
	"context"
	"strings"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/convert"
)

// Row is one source of the import hub. Form is the web form's service_type (0: no web form); Builtin rows can be started.
type Row struct {
	Key, Title, Group string
	Builtin           bool
	Form              structs.GitServiceType
	Mapping           bool
}

func builtin(s structs.GitServiceType) Row {
	return Row{Key: s.Name(), Title: s.Title(), Group: "hosts", Builtin: true, Form: s, Mapping: true}
}

// table is the source matrix in hub order (contract D3, A-414 item 3).
var table = []Row{
	builtin(structs.GithubService),
	builtin(structs.GiteaService),
	builtin(structs.GitlabService),
	builtin(structs.GogsService),
	builtin(structs.OneDevService),
	builtin(structs.GitBucketService),
	builtin(structs.CodebaseService),
	builtin(structs.CodeCommitService),
	{Key: "git", Title: "Repository URL", Group: "url", Builtin: true, Form: structs.PlainGitService},
	{Key: "bitbucketserver", Title: "Bitbucket Server", Group: "url", Builtin: true},
	{Key: "bitbucketcloud", Title: "Bitbucket Cloud", Group: "url", Builtin: true},
	{Key: "fogbugz", Title: "FogBugz", Group: "trackers", Mapping: true},
	{Key: "jira", Title: "Jira", Group: "trackers", Mapping: true},
	{Key: "manifest", Title: "Manifest files", Group: "trackers"},
	{Key: "csv", Title: "CSV", Group: "trackers", Mapping: true},
	{Key: "subversion", Title: "Subversion", Group: "legacy"},
	{Key: "mercurial", Title: "Mercurial", Group: "legacy"},
	{Key: "tfvc", Title: "TFVC", Group: "legacy"},
}

// SourceKey is the source a start with this service name imports as: an empty or unknown name is plain Git (RM-16).
func SourceKey(service string) string {
	switch s := strings.ToLower(service); s {
	case "bitbucketserver", "bitbucketcloud":
		return s
	}
	return convert.ToGitServiceType(service).Name()
}

func builtinRow(key string) (Row, bool) {
	for _, r := range table {
		if r.Builtin && r.Key == key {
			return r, true
		}
	}
	return Row{}, false
}

// Enabled reports whether key is a built-in source whose instance switch is on.
func Enabled(key string) bool {
	_, ok := builtinRow(key)
	return ok && registry.Bool(registry.KeyImportEnabled(key), registry.Scope{Kind: registry.ScopeInstance})
}

// RefusedSource is the refusal of a start.
type RefusedSource struct {
	Key     string
	Unknown bool
}

func (e *RefusedSource) Error() string {
	if e.Unknown {
		return "rule import.source: unknown import source"
	}
	r, _ := builtinRow(e.Key)
	return "rule " + registry.KeyImportEnabled(e.Key) + ": the " + r.Title + " importer is turned off by the site administrator"
}

// Title is the display name of a built-in source.
func Title(key string) string {
	r, _ := builtinRow(key)
	return r.Title
}

// CheckStart is nil only for an enabled built-in source.
func CheckStart(key string) error {
	if Enabled(key) {
		return nil
	}
	_, known := builtinRow(key)
	return &RefusedSource{Key: key, Unknown: !known}
}

// CheckRetry refuses the retry of an import that finished or whose source is switched off. It reads only the service of
// the task and decrypts nothing.
func CheckRetry(ctx context.Context, repoID int64) error {
	t, err := admin_model.GetMigratingTask(ctx, repoID)
	if err != nil {
		if !admin_model.IsErrTaskDoesNotExist(err) {
			log.Error("CheckRetry: GetMigratingTask: %v", err)
		}
		return err
	}
	switch t.Status {
	case structs.TaskStatusQueued, structs.TaskStatusRunning: // RetryMigrateTask does nothing for these
		return nil
	case structs.TaskStatusFailed, structs.TaskStatusStopped:
		var payload struct{ GitServiceType structs.GitServiceType }
		if err := json.Unmarshal([]byte(t.PayloadContent), &payload); err != nil {
			return err
		}
		return CheckStart(SourceKey(payload.GitServiceType.Name()))
	}
	return util.ErrNotExist
}

// Offered drops the disabled services from the web form's service list.
func Offered(services []structs.GitServiceType) []structs.GitServiceType {
	out := make([]structs.GitServiceType, 0, len(services))
	for _, s := range services {
		if Enabled(SourceKey(s.Name())) {
			out = append(out, s)
		}
	}
	return out
}

// Matrix is the hub's rows: every guidance row and every enabled built-in row.
func Matrix() []Row {
	out := make([]Row, 0, len(table))
	for _, r := range table {
		if !r.Builtin || Enabled(r.Key) {
			out = append(out, r)
		}
	}
	return out
}
