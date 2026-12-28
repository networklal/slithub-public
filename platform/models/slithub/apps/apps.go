// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package apps stores installable apps, their installations, install requests, public keys and installation tokens
// (contract S34 section 3, BR-API-04-001, -002, -005, -007).
package apps

import (
	"context"
	"encoding/json"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(App))
	db.RegisterModel(new(Installation))
	db.RegisterModel(new(InstallationRepo))
	db.RegisterModel(new(Request))
	db.RegisterModel(new(Key))
	db.RegisterModel(new(Token))
}

// Installation targets and request states.
const (
	TargetUser         = "user"
	TargetOrganization = "organization"
	TargetInstance     = "instance"
	StatusPending      = "pending"
	StatusApproved     = "approved"
	StatusDenied       = "denied"
	VisibilityPublic   = "public"
	VisibilityPrivate  = "private"
)

// Permissions maps a resource to its level ("read" or "write").
type Permissions map[string]string

// App is an installable app owned by a user or an organisation, with its bot account.
type App struct {
	ID            int64              `xorm:"pk autoincr"`
	OwnerID       int64              `xorm:"INDEX NOT NULL UNIQUE(owner_name)"`
	LowerName     string             `xorm:"VARCHAR(100) NOT NULL UNIQUE(owner_name)"`
	Name          string             `xorm:"VARCHAR(100) NOT NULL"`
	Description   string             `xorm:"TEXT"`
	CallbackURLs  string             `xorm:"TEXT"`
	SetupURL      string             `xorm:"TEXT"`
	WebhookURL    string             `xorm:"TEXT"`
	WebhookActive bool               `xorm:"NOT NULL DEFAULT false"`
	WebhookSecret string             `xorm:"TEXT"`
	Visibility    string             `xorm:"VARCHAR(8) NOT NULL"`
	Permissions   string             `xorm:"TEXT"`
	Events        string             `xorm:"TEXT"`
	BotID         int64              `xorm:"NOT NULL UNIQUE"`
	CreatedBy     int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix   timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix   timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (App) TableName() string { return "slithub_app" }

// Installation is an app installed on one account (0 for the instance) with an active and a pending permission set.
type Installation struct {
	ID                 int64              `xorm:"pk autoincr"`
	AppID              int64              `xorm:"INDEX NOT NULL UNIQUE(app_account)"`
	AccountID          int64              `xorm:"INDEX NOT NULL UNIQUE(app_account)"`
	Target             string             `xorm:"VARCHAR(16) NOT NULL UNIQUE(app_account)"`
	Permissions        string             `xorm:"TEXT"`
	Events             string             `xorm:"TEXT"`
	PendingPermissions string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	OwnerHookID        int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy          int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix        timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix        timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (Installation) TableName() string { return "slithub_app_installation" }

// InstallationRepo is one chosen repository of an installation with its webhook.
type InstallationRepo struct {
	ID             int64 `xorm:"pk autoincr"`
	InstallationID int64 `xorm:"NOT NULL UNIQUE(inst_repo)"`
	RepoID         int64 `xorm:"NOT NULL UNIQUE(inst_repo) INDEX"`
	WebhookID      int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (InstallationRepo) TableName() string { return "slithub_app_installation_repo" }

// Request is a request to install an app on repositories of an organisation.
type Request struct {
	ID          int64              `xorm:"pk autoincr"`
	AppID       int64              `xorm:"INDEX NOT NULL"`
	OrgID       int64              `xorm:"INDEX NOT NULL"`
	RequesterID int64              `xorm:"NOT NULL"`
	RepoIDs     string             `xorm:"TEXT"`
	Status      string             `xorm:"VARCHAR(10) NOT NULL"`
	DecidedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	DecidedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (Request) TableName() string { return "slithub_app_request" }

// Key is a stored public key of an app; the private key is never stored.
type Key struct {
	ID          int64              `xorm:"pk autoincr"`
	AppID       int64              `xorm:"INDEX NOT NULL"`
	PublicKey   string             `xorm:"TEXT NOT NULL"`
	Fingerprint string             `xorm:"VARCHAR(64) NOT NULL"`
	CreatedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (Key) TableName() string { return "slithub_app_key" }

// Token links an access token of the bot to the installation that minted it.
type Token struct {
	TokenID        int64              `xorm:"pk"`
	InstallationID int64              `xorm:"INDEX NOT NULL"`
	Permissions    string             `xorm:"TEXT"`
	CreatedUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (Token) TableName() string { return "slithub_app_token" }

// NoPaging lists every row.
var NoPaging = db.ListOptions{}

// Encode writes v as the JSON of a TEXT column.
func Encode(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// DecodePermissions reads a permission column; "" is nil.
func DecodePermissions(s string) Permissions {
	if s == "" {
		return nil
	}
	p := Permissions{}
	_ = json.Unmarshal([]byte(s), &p)
	return p
}

// DecodeList reads a JSON list column.
func DecodeList[T any](s string) []T {
	var out []T
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}

// GetApp returns app id or nil.
func GetApp(ctx context.Context, id int64) (*App, error) {
	a := &App{}
	has, err := db.GetEngine(ctx).ID(id).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// CountApps counts the apps of ownerID.
func CountApps(ctx context.Context, ownerID int64) (int64, error) {
	return db.GetEngine(ctx).Where("owner_id = ?", ownerID).Count(new(App))
}

// NameTaken reports whether ownerID has an app named lowerName other than exceptID.
func NameTaken(ctx context.Context, ownerID int64, lowerName string, exceptID int64) (bool, error) {
	return db.GetEngine(ctx).Where("owner_id = ? AND lower_name = ? AND id <> ?", ownerID, lowerName, exceptID).Exist(new(App))
}

// ListApps returns a page of the apps of ownerID and their total.
func ListApps(ctx context.Context, ownerID int64, opts db.ListOptions) ([]*App, int64, error) {
	var out []*App
	sess := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Asc("id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	total, err := sess.FindAndCount(&out)
	return out, total, err
}

// GetInstallation returns installation id or nil.
func GetInstallation(ctx context.Context, id int64) (*Installation, error) {
	i := &Installation{}
	has, err := db.GetEngine(ctx).ID(id).Get(i)
	if err != nil || !has {
		return nil, err
	}
	return i, nil
}

// FindInstallation returns the installation of app on account and target, or nil.
func FindInstallation(ctx context.Context, appID, accountID int64, target string) (*Installation, error) {
	i := &Installation{}
	has, err := db.GetEngine(ctx).Where("app_id = ? AND account_id = ? AND target = ?", appID, accountID, target).Get(i)
	if err != nil || !has {
		return nil, err
	}
	return i, nil
}

// ListInstallations returns the installations matching cond with args, oldest first.
func ListInstallations(ctx context.Context, cond string, args ...any) ([]*Installation, error) {
	var out []*Installation
	return out, db.GetEngine(ctx).Where(cond, args...).Asc("id").Find(&out)
}

// InstallationRepos returns the repository rows of an installation.
func InstallationRepos(ctx context.Context, installationID int64) ([]*InstallationRepo, error) {
	var out []*InstallationRepo
	return out, db.GetEngine(ctx).Where("installation_id = ?", installationID).Asc("id").Find(&out)
}

// GetRequest returns request id or nil.
func GetRequest(ctx context.Context, id int64) (*Request, error) {
	r := &Request{}
	has, err := db.GetEngine(ctx).ID(id).Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

// ListRequests returns a page of the requests of orgID, pending first, newest first, and the total.
func ListRequests(ctx context.Context, orgID int64, opts db.ListOptions) ([]*Request, int64, error) {
	var out []*Request
	sess := db.GetEngine(ctx).Where("org_id = ?", orgID).OrderBy("CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_unix DESC, id DESC")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	total, err := sess.FindAndCount(&out)
	return out, total, err
}

// ListKeys returns the keys of an app.
func ListKeys(ctx context.Context, appID int64) ([]*Key, error) {
	var out []*Key
	return out, db.GetEngine(ctx).Where("app_id = ?", appID).Asc("id").Find(&out)
}

// InstallationTokens returns the token rows of an installation.
func InstallationTokens(ctx context.Context, installationID int64) ([]*Token, error) {
	var out []*Token
	return out, db.GetEngine(ctx).Where("installation_id = ?", installationID).Find(&out)
}
