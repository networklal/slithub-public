// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package erasure holds the account deletion and erasure requests of contract C2 (NFR-020, 11-IAM-06),
// the keyed e-mails of deleted accounts and the cleaner list that every account deletion runs.
package erasure

import (
	"context"
	"encoding/json"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Request kinds, subject types and states (C2 section 3).
const (
	KindDelete = "delete"
	KindErase  = "erase"

	SubjectUser     = "user"
	SubjectImported = "imported"

	StatePending   = "pending"
	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// Owners of the sign-in block of a request (login_hold, contract X17f section 3).
const (
	HoldUnknown     = ""            // a request of a build before X17f: nobody knows who holds the block, so it stays
	HoldHeld        = "held"        // this request holds the block and no administrator set one
	HoldIndependent = "independent" // an administrator set a block
	HoldEnded       = "ended"       // the request holds no block any more
)

const purgeHoldTable = "slithub_purge_hold"

func init() {
	db.RegisterModel(new(Request))
	db.RegisterModel(new(ErasedEmail))
	db.RegisterModel(new(PurgeHold))
	RegisterCleaner(purgeHoldTable, DeletePurgeHolds) // the only end of a purge hold (A-227)
}

// Request is one row of slithub_erasure.
type Request struct {
	ID                   int64              `xorm:"pk autoincr"`
	Kind                 string             `xorm:"VARCHAR(16) NOT NULL"`
	SubjectType          string             `xorm:"VARCHAR(16) NOT NULL"`
	UserID               int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	ServiceType          int                `xorm:"NOT NULL DEFAULT 0"`
	OriginalAuthorID     int64              `xorm:"NOT NULL DEFAULT 0"`
	OriginalHost         string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	DeleteContributions  bool               `xorm:"NOT NULL"`
	SelfService          bool               `xorm:"NOT NULL"`
	State                string             `xorm:"VARCHAR(16) INDEX NOT NULL"`
	PriorProhibitLogin   bool               `xorm:"NOT NULL"`
	PriorIsActive        bool               `xorm:"NOT NULL"`
	PriorIsAdmin         bool               `xorm:"NOT NULL"`
	PriorIsRestricted    bool               `xorm:"NOT NULL"`
	PriorMaxRepoCreation int                `xorm:"NOT NULL"`
	RequestedBy          int64              `xorm:"NOT NULL"`
	RequestedUnix        timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	DueUnix              timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	StartedUnix          timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	CompletedUnix        timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	Failure              string             `xorm:"TEXT"`
	Report               string             `xorm:"TEXT"`
	RedactionDigest      string             `xorm:"VARCHAR(64)"`
	EndEventID           int64              `xorm:"NOT NULL DEFAULT 0"`
	LoginHold            string             `xorm:"VARCHAR(16) NOT NULL DEFAULT ''"`
	// Names are the subject's names of an erasure until a request completes (contract X20b 23); never in ToAPI.
	Names string `xorm:"TEXT"` // slithub: NFR-020
}

func (Request) TableName() string { return "slithub_erasure" }

// PurgeHold is one row of slithub_purge_hold: a purge that committed its disabling write. The row stays until the
// account is deleted, so the account never counts as the remaining administrator meanwhile (contract X17f 4.3, A-227).
type PurgeHold struct {
	ID          int64              `xorm:"pk autoincr"`
	UserID      int64              `xorm:"INDEX NOT NULL"`
	ErasureID   int64              `xorm:"NOT NULL DEFAULT 0"` // 0: a direct purge
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (PurgeHold) TableName() string { return purgeHoldTable }

// OutstandingHold reports whether the request may still hold the sign-in block of its account (contract X17f 4.6):
// open or failed with a known or unknown owner, or cancelled with an unknown one.
func (r *Request) OutstandingHold() bool {
	switch r.State {
	case StatePending, StateRunning, StateFailed:
		return r.LoginHold == HoldHeld || r.LoginHold == HoldUnknown
	case StateCancelled:
		return r.LoginHold == HoldUnknown
	}
	return false
}

// Pseudonym is the name that replaces the subject's names: erased-<id>.
func (r *Request) Pseudonym() string { return "erased-" + strconv.FormatInt(r.ID, 10) }

// Step is one entry of report.irreversible.
type Step struct {
	Step  string `json:"step"`
	Count int64  `json:"count"`
}

// Counts are the start counts stored at the claim (report.start) that irreversible compares against.
type Counts struct {
	AccountExists bool  `json:"account_exists"`
	PasswdSet     bool  `json:"passwd_set"`
	Memberships   int64 `json:"memberships"`
	Issues        int64 `json:"issues"`
	Repos         int64 `json:"repos"`
	Orgs          int64 `json:"orgs"`
	Packages      int64 `json:"packages"`
}

// Report is the JSON of the report column (C2 section 5).
type Report struct {
	AccountDeleted            bool     `json:"account_deleted"`
	IssuesDeleted             int64    `json:"issues_deleted"`
	AuditEventsPseudonymised  int64    `json:"audit_events_pseudonymised"`
	ImportedRowsPseudonymised int64    `json:"imported_rows_pseudonymised"`
	TrackedTimesRemoved       int64    `json:"tracked_times_removed"`
	EmailsMapped              int64    `json:"emails_mapped"`
	TokensLinkedOnly          int64    `json:"tokens_linked_only"`
	Cleaners                  []string `json:"cleaners"`
	Irreversible              []Step   `json:"irreversible"`
	PasswordResetRequired     bool     `json:"password_reset_required"`
	Warnings                  []string `json:"warnings"`
	Start                     *Counts  `json:"start,omitempty"`
}

// GetReport decodes the report column for the display; an empty or unreadable column gives an empty report.
func (r *Request) GetReport() *Report {
	rep, _ := r.ParseReport()
	return rep
}

// ParseReport decodes the report column and returns the decode error, for a decision that depends on the recorded
// steps (contract X17f 4.5); an empty column gives an empty report. The report is never nil.
func (r *Request) ParseReport() (*Report, error) {
	rep := &Report{}
	var err error
	if r.Report != "" {
		err = json.Unmarshal([]byte(r.Report), rep)
	}
	if rep.Cleaners == nil {
		rep.Cleaners = []string{}
	}
	if rep.Irreversible == nil {
		rep.Irreversible = []Step{}
	}
	if rep.Warnings == nil {
		rep.Warnings = []string{}
	}
	return rep, err
}

// SetReport encodes the report into the column.
func (r *Request) SetReport(rep *Report) {
	b, _ := json.Marshal(rep)
	r.Report = string(b)
}

// Insert stores a new request.
func Insert(ctx context.Context, r *Request) error {
	return db.Insert(ctx, r)
}

// GetByID returns the request or nil when there is none.
func GetByID(ctx context.Context, id int64) (*Request, error) {
	r := &Request{}
	has, err := db.GetEngine(ctx).ID(id).Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

// HasOpen reports whether the user has a pending or running request (Submit check 4).
func HasOpen(ctx context.Context, userID int64) (bool, error) {
	return db.GetEngine(ctx).Where("subject_type = ? AND user_id = ?", SubjectUser, userID).
		In("state", StatePending, StateRunning).Exist(new(Request))
}

// CommittedCond selects the users who are committed to deletion and therefore never count as the remaining
// administrator (contract X17f section 2): (a) an open request, (b) a blocked sign-in that a failed request holds or
// may hold, or that a cancelled request of unknown owner may hold, (c) a purge hold. It reads the table user.
func CommittedCond() builder.Cond {
	requests := func(cond builder.Cond) *builder.Builder {
		return builder.Select("user_id").From("slithub_erasure").Where(builder.Eq{"subject_type": SubjectUser}.And(cond))
	}
	return builder.Or(
		builder.In("id", requests(builder.In("state", StatePending, StateRunning))),
		builder.And(
			builder.Eq{"prohibit_login": true},
			builder.In("id", requests(builder.Or(
				builder.And(builder.Eq{"state": StateFailed}, builder.In("login_hold", HoldHeld, HoldUnknown)),
				builder.And(builder.Eq{"state": StateCancelled}, builder.Eq{"login_hold": HoldUnknown}),
			))),
		),
		builder.In("id", builder.Select("user_id").From(purgeHoldTable)),
	)
}

// AccountRequests lists every request for the account userID, oldest first.
func AccountRequests(ctx context.Context, userID int64) ([]*Request, error) {
	var list []*Request
	return list, db.GetEngine(ctx).Where("subject_type = ? AND user_id = ?", SubjectUser, userID).Asc("id").Find(&list)
}

// SetLoginHold writes hold to the open and failed requests of the account and to the cancelled ones of unknown owner.
func SetLoginHold(ctx context.Context, userID int64, hold string) error {
	_, err := db.GetEngine(ctx).Where("subject_type = ? AND user_id = ?", SubjectUser, userID).
		And(builder.Or(
			builder.In("state", StatePending, StateRunning, StateFailed),
			builder.And(builder.Eq{"state": StateCancelled}, builder.Eq{"login_hold": HoldUnknown}),
		)).Cols("login_hold").NoAutoCondition().Update(&Request{LoginHold: hold})
	return err
}

// MoveState changes the state of the request from one value to another; false when it no longer is in from.
func MoveState(ctx context.Context, id int64, from, to string) (bool, error) {
	res, err := db.GetEngine(ctx).Exec("UPDATE slithub_erasure SET state = ? WHERE id = ? AND state = ?", to, id, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

type requestKey struct{}

// WithRequest names the running request in ctx, so a purge hold of the deletion below it records the request.
func WithRequest(ctx context.Context, requestID int64) context.Context {
	return context.WithValue(ctx, requestKey{}, requestID)
}

// HoldPurge records that a purge of userID is about to commit its disabling write.
func HoldPurge(ctx context.Context, userID int64) error {
	requestID, _ := ctx.Value(requestKey{}).(int64)
	return db.Insert(ctx, &PurgeHold{UserID: userID, ErasureID: requestID})
}

// DeletePurgeHolds removes every purge hold of the account (cleaner of the account deletion).
func DeletePurgeHolds(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(PurgeHold))
}

// ClearNames removes the stored names from every request of the account.
func ClearNames(ctx context.Context, userID int64) error {
	_, err := db.GetEngine(ctx).Exec("UPDATE slithub_erasure SET names = ? WHERE subject_type = ? AND user_id = ?", "", SubjectUser, userID)
	return err
}

// Claim moves a pending request to running; false when another runner holds it (C2 4.1).
func Claim(ctx context.Context, r *Request) (bool, error) {
	res, err := db.GetEngine(ctx).Exec("UPDATE slithub_erasure SET state = ?, started_unix = ?, report = ? WHERE id = ? AND state = ?",
		StateRunning, r.StartedUnix, r.Report, r.ID, StatePending)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UpdateCols writes the named columns of the request (WHERE id).
func UpdateCols(ctx context.Context, r *Request, cols ...string) error {
	_, err := db.GetEngine(ctx).ID(r.ID).Cols(cols...).NoAutoCondition().Update(r)
	return err
}

// List returns the requests newest first and the total.
func List(ctx context.Context, opts db.ListOptions) ([]*Request, int64, error) {
	sess := db.GetEngine(ctx).Desc("id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	list := make([]*Request, 0, opts.PageSize)
	total, err := sess.FindAndCount(&list)
	return list, total, err
}

// DuePending lists the pending requests due at or before now.
func DuePending(ctx context.Context, now timeutil.TimeStamp) ([]*Request, error) {
	var list []*Request
	return list, db.GetEngine(ctx).Where("state = ? AND due_unix <= ?", StatePending, now).Asc("id").Find(&list)
}

// StaleRunning lists the running requests started before the given time (an earlier process).
func StaleRunning(ctx context.Context, before timeutil.TimeStamp) ([]*Request, error) {
	var list []*Request
	return list, db.GetEngine(ctx).Where("state = ? AND started_unix < ?", StateRunning, before).Asc("id").Find(&list)
}
