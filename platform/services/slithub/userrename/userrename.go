// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package userrename keeps the stored name of an account and its repository directory together (contract X17g,
// BR-IAM-03-015). The rows change first; the directory moves once, as the last step before the commit; after a
// commit that failed or may have failed the directory follows the stored name, but only with proven ownership.
// Nothing here copies, merges, empties or removes a file.
package userrename

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag"
)

// Codes of the log line "scim: rename of account <id>: <code>"; operability explains the repair.
const (
	CodeTargetOccupied    = "target_occupied"    // something exists under the new name
	CodeFilesUnclear      = "files_unclear"      // the old directory is not provably the one of the account
	CodeFilesUnreadable   = "files_unreadable"   // the proof could not be read
	CodeMoveFailed        = "move_failed"        // the one move returned an error
	CodeSettlementStarted = "settlement_started" // the commit is in doubt, the settlement begins
	CodeSettled           = "settled"            // name and directory agree
	CodeManualRepair      = "manual_repair"      // they may differ, nothing more was moved
)

// report writes a code. The account ID and the code are all that a line holds: no name, path or error text (A-266).
func report(userID int64, code string) {
	log.Error("scim: rename of account %d: %s", userID, code)
}

// Error is a move that was refused or failed. Its text is the code; the cause may hold a path, so it is there only
// for the failure class.
type Error struct {
	Code  string
	cause error
}

func (e *Error) Error() string { return e.Code }
func (e *Error) Unwrap() error { return e.cause }

var (
	errNoTransaction = errors.New("userrename needs a transaction")
	errSpelling      = errors.New("userrename needs another name, not another spelling of it")
	errNotRowsOnly   = errors.New("the rename did not leave the directory to userrename")
	errLostEvent     = errors.New("the rename was rolled back because its audit event could not be written")
	errReservation   = errors.New("the reserved name is never stored")
)

type rowsKey struct{}

// rowsMark allows one RenameUser call, named by its values and its database session, to leave the directory alone.
type rowsMark struct {
	userID           int64
	oldName, newName string
	session          db.Engine
	used             bool
}

// RowsOnly reports, once, whether this RenameUser call runs inside Rows, which moves the directory later. It is the
// hook in services/user and is false for every other caller.
func RowsOnly(ctx context.Context, userID int64, oldName, newName string) bool {
	m, ok := ctx.Value(rowsKey{}).(*rowsMark)
	if !ok || m.used || !db.InTransaction(ctx) || db.GetEngine(ctx) != m.session ||
		m.userID != userID || m.oldName != oldName || m.newName != newName {
		return false
	}
	m.used = true
	return true
}

// Rows changes the rows of a rename inside the caller's transaction and records its event; a lost event is an error.
// rename is RenameUser (a parameter, because services/user imports this package) and gets the marked context.
func Rows(ctx context.Context, u *user_model.User, newName string, rename func(context.Context) error) error {
	if !db.InTransaction(ctx) {
		return errNoTransaction
	}
	oldName := u.Name
	if strings.EqualFold(oldName, newName) {
		return errSpelling
	}
	m := &rowsMark{userID: u.ID, oldName: oldName, newName: newName, session: db.GetEngine(ctx)}
	if err := rename(context.WithValue(ctx, rowsKey{}, m)); err != nil {
		return err
	}
	if !m.used { // not reachable today; then the directory has moved although the caller rolls back
		report(u.ID, CodeManualRepair)
		return errNotRowsOnly
	}
	audit.Record(ctx, audit_model.UserName, u, "previous_name", oldName)
	if !db.InTransaction(ctx) { // the writer reports nothing, but a failed event ends the transaction (A-255)
		return errLostEvent
	}
	return nil
}

// Move is the directory part of one rename.
type Move struct {
	userID           int64
	oldName, newName string
	dir              os.FileInfo // the directory as read before the move: its identity
	started          bool
}

// NewMove prepares the move for Rows with the same names. It touches nothing.
func NewMove(userID int64, oldName, newName string) *Move {
	return &Move{userID: userID, oldName: oldName, newName: newName}
}

// Run moves the directory to the new name (contract X17g 4.3). It must be the last step before the commit of the
// transaction that holds the new name in its uncommitted row. Every error is an *Error.
func (m *Move) Run(ctx context.Context) error {
	if err := m.run(ctx); err != nil {
		report(m.userID, err.Code)
		return err
	}
	return nil
}

func (m *Move) run(ctx context.Context) *Error {
	if !db.InTransaction(ctx) {
		return &Error{Code: CodeFilesUnreadable, cause: errNoTransaction}
	}
	oldPath, newPath := gitrepo.UserLocalPath(m.oldName), gitrepo.UserLocalPath(m.newName)
	target, err := lstat(newPath)
	if err != nil {
		return &Error{Code: CodeFilesUnreadable, cause: err}
	}
	if target != nil {
		return &Error{Code: CodeTargetOccupied}
	}
	dir, err := lstat(oldPath)
	if err != nil {
		return &Error{Code: CodeFilesUnreadable, cause: err}
	}
	if dir != nil && !dir.IsDir() {
		return &Error{Code: CodeFilesUnclear}
	}
	repos, err := repositories(ctx, m.userID)
	if err != nil {
		return &Error{Code: CodeFilesUnreadable, cause: err}
	}
	if dir == nil {
		if len(repos) > 0 {
			return &Error{Code: CodeFilesUnclear}
		}
		return nil
	}
	owned, err := holdsExactly(oldPath, repos)
	if err != nil {
		return &Error{Code: CodeFilesUnreadable, cause: err}
	}
	if !owned {
		return &Error{Code: CodeFilesUnclear}
	}
	m.dir, m.started = dir, true
	if err := util.RenameWithRetry(oldPath, newPath); err != nil {
		return &Error{Code: CodeMoveFailed, cause: err}
	}
	return nil
}

// Settle runs after the transaction of a started move ended with an error (contract X17g 4.4). It makes the directory
// agree with the stored name when that is certain, else it moves nothing and announces a manual repair. wait bounds
// each wait for a lock on PostgreSQL: two of them and the shorter one of the reservation are about 25 seconds with
// the default SLOW_QUERY_THRESHOLD, and about 30 when that is 0 or at least twice the wait. On SQLite the start of
// the transaction waits for the one writer, at most SQLITE_TIMEOUT.
func (m *Move) Settle(ctx context.Context, wait time.Duration) {
	if !m.started {
		return
	}
	report(m.userID, CodeSettlementStarted) // before any wait
	code := CodeManualRepair
	if !db.InTransaction(ctx) { // only an own transaction is certainly rolled back
		_ = db.WithTx(context.WithoutCancel(ctx), func(ctx context.Context) error {
			if m.settle(ctx, wait) {
				code = CodeSettled
			}
			return errReservation // always: the reserved name must not be stored
		})
	}
	report(m.userID, code)
}

// settle reports whether name and directory certainly agree. Every error means no.
func (m *Move) settle(ctx context.Context, wait time.Duration) bool {
	if err := setLockTimeout(ctx, wait); err != nil {
		return false
	}
	if err := adminflag.LockTarget(ctx, &user_model.User{ID: m.userID}); err != nil { // also waits for the transaction in doubt
		return false
	}
	u, err := user_model.GetUserByID(ctx, m.userID)
	if err != nil {
		return false
	}
	oldPath, newPath := gitrepo.UserLocalPath(m.oldName), gitrepo.UserLocalPath(m.newName)
	switch u.LowerName {
	case strings.ToLower(m.newName):
		return m.isAt(newPath) && absent(oldPath)
	case strings.ToLower(m.oldName):
		if m.isAt(oldPath) {
			return absent(newPath)
		}
		return m.moveBack(ctx, oldPath, newPath, wait)
	default:
		return false
	}
}

// moveBack reserves the new name, so that no other account can take it, proves identity and ownership and moves the
// directory back once. The caller rolls the reservation back.
func (m *Move) moveBack(ctx context.Context, oldPath, newPath string, wait time.Duration) bool {
	// this statement holds the new name; one that waits longer than the threshold is logged with its values
	if threshold := setting.Database.SlowQueryThreshold; threshold > 0 {
		wait = min(wait, threshold/2)
	}
	if err := setLockTimeout(ctx, wait); err != nil {
		return false
	}
	n, err := db.GetEngine(ctx).ID(m.userID).Cols("name", "lower_name").NoAutoTime().
		Update(&user_model.User{Name: m.newName, LowerName: strings.ToLower(m.newName)})
	if err != nil || n != 1 {
		return false
	}
	if !absent(oldPath) || !m.isAt(newPath) {
		return false
	}
	repos, err := repositories(ctx, m.userID)
	if err != nil {
		return false
	}
	if owned, err := holdsExactly(newPath, repos); err != nil || !owned {
		return false
	}
	return util.RenameWithRetry(newPath, oldPath) == nil
}

// setLockTimeout bounds the waits for locks until the transaction ends. 0 would switch the limit off.
func setLockTimeout(ctx context.Context, wait time.Duration) error {
	if !setting.Database.Type.IsPostgreSQL() {
		return nil
	}
	_, err := db.GetEngine(ctx).Exec("SET LOCAL lock_timeout = " + strconv.FormatInt(max(wait.Milliseconds(), 1), 10)) // takes no parameter
	return err
}

// repositories lists the lower names of the repositories that the database gives to the account.
func repositories(ctx context.Context, userID int64) (names []string, err error) {
	err = db.GetEngine(ctx).Table("repository").Cols("lower_name").Where("owner_id = ?", userID).Find(&names)
	return names, err
}

// holdsExactly reports whether the directory holds the directory of every repository, the wikis of some of them and
// nothing else. This is the proof of ownership: after an interrupted rename the name of a directory proves nothing.
func holdsExactly(path string, repos []string) (bool, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, err
	}
	missing, wikis := make(map[string]bool, len(repos)), make(map[string]bool, len(repos))
	for _, name := range repos {
		missing[name+".git"], wikis[name+".wiki.git"] = true, true
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case !e.IsDir(): // also a link
			return false, nil
		case missing[name]:
			delete(missing, name)
		case !wikis[name]:
			return false, nil
		}
	}
	return len(missing) == 0, nil
}

// lstat reads what is under path without following a link; nil when nothing is.
func lstat(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // nothing there is an answer
	}
	return info, err
}

func absent(path string) bool {
	info, err := lstat(path)
	return err == nil && info == nil
}

// isAt reports whether the directory that Run moved is under path.
func (m *Move) isAt(path string) bool {
	info, err := lstat(path)
	return err == nil && info != nil && os.SameFile(info, m.dir)
}
