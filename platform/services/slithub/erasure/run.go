// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	erasure_model "gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	issue_service "gitea.dev/services/issue"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

// counts are the start counts of C2 4.1 for the account (all zero when it does not exist).
func counts(ctx context.Context, uid int64) (*erasure_model.Counts, error) {
	c := &erasure_model.Counts{}
	if uid <= 0 {
		return c, nil
	}
	u, err := user_model.GetUserByID(ctx, uid)
	if user_model.IsErrUserNotExist(err) {
		return c, nil
	} else if err != nil {
		return nil, err
	}
	c.AccountExists, c.PasswdSet = true, u.Passwd != ""
	if c.Memberships, err = organization.GetOrganizationCount(ctx, u); err != nil {
		return nil, err
	}
	if c.Issues, err = db.GetEngine(ctx).Where("poster_id = ? AND is_pull = ?", uid, false).Count(new(issues_model.Issue)); err != nil {
		return nil, err
	}
	if c.Repos, err = repo_model.CountRepositories(ctx, repo_model.CountRepositoryOptions{OwnerID: uid}); err != nil {
		return nil, err
	}
	if c.Orgs, err = db.GetEngine(ctx).Table("team").Join("INNER", "team_user", "team_user.team_id = team.id").
		Where("team_user.uid = ? AND team.lower_name = ?", uid, strings.ToLower(organization.OwnerTeamName)).Count(); err != nil {
		return nil, err
	}
	if has, err := packages_model.HasOwnerPackages(ctx, uid); err != nil {
		return nil, err
	} else if has {
		c.Packages = 1
	}
	return c, nil
}

// runner holds what one run learned, for the report and the failure path.
type runner struct {
	doer      *user_model.User
	r         *erasure_model.Request
	rep       *erasure_model.Report
	names     *nameSet
	redacted  int64
	digest    string
	issuesDel int64
}

// run executes a claimed (running) request; its failure is recorded on the request and returned.
func run(ctx context.Context, doer *user_model.User, r *erasure_model.Request) (err error) {
	x := &runner{doer: doer, r: r, rep: r.GetReport(), names: &nameSet{}}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
		if err != nil {
			if ferr := x.fail(ctx, err); ferr != nil {
				log.Error("erasure %d: recording the failure: %v", r.ID, ferr)
			}
			if len(x.names.list) > 0 { // X4-14: the raw cause, which may name the subject, never leaves run
				err = fmt.Errorf("erasure %d (%s): %s", r.ID, r.Pseudonym(), x.names.scrub(err.Error(), r.Pseudonym()))
			}
		}
	}()
	if r.SubjectType == erasure_model.SubjectImported {
		return x.completeImported(ctx)
	}
	u, err := user_model.GetUserByID(ctx, r.UserID)
	if err != nil && !user_model.IsErrUserNotExist(err) {
		return err
	}
	existed := u != nil
	if existed {
		if err := checkAccount(ctx, u, r.DeleteContributions); err != nil {
			return err
		}
		x.names.addAccount(ctx, u)
	}
	if r.Kind == erasure_model.KindErase {
		if err := x.keepNames(ctx, !existed); err != nil {
			return err
		}
	}
	if existed {
		if err := x.steps(ctx, u); err != nil {
			return err
		}
	}
	if r.Kind == erasure_model.KindErase {
		return x.erase(ctx, !existed)
	}
	return x.complete(ctx, nil)
}

// keepNames stores the names on the request before the account is deleted and the audit log is rewritten, so a
// request submitted after a failed or cancelled one still knows the names that log no longer holds (contract X20b finding 23).
func (x *runner) keepNames(ctx context.Context, deletedBefore bool) error {
	if deletedBefore {
		earlier, err := erasure_model.AccountRequests(ctx, x.r.UserID)
		if err != nil {
			return err
		}
		for _, r := range earlier {
			if r.Names != "" {
				if err := x.names.decode(r.Names); err != nil {
					return fmt.Errorf("stored names of request %d: %w", r.ID, err)
				}
			}
		}
	}
	if err := x.names.collect(ctx, x.r.UserID); err != nil {
		return err
	}
	var err error
	if x.r.Names, err = x.names.encode(); err != nil {
		return err
	}
	return erasure_model.UpdateCols(ctx, x.r, "names")
}

// steps runs steps 1 to 3 of C2 4.1.
func (x *runner) steps(ctx context.Context, u *user_model.User) error {
	orgs, err := db.Find[organization.Organization](ctx, organization.FindOrgOptions{UserID: u.ID, IncludeVisibility: structs.VisibleTypePrivate})
	if err != nil {
		return err
	}
	for _, org := range orgs {
		if err := org_service.RemoveOrgUser(ctx, org, u); err != nil {
			return err
		}
	}
	if x.r.DeleteContributions {
		var issues []*issues_model.Issue
		if err := db.GetEngine(ctx).Where("poster_id = ? AND is_pull = ?", u.ID, false).Find(&issues); err != nil {
			return err
		}
		for _, issue := range issues {
			if err := issue_service.DeleteIssue(ctx, x.doer, issue); err != nil {
				return err
			}
			x.issuesDel++
		}
		x.rep.IssuesDeleted = x.issuesDel
	}
	emails, err := erasure_model.AccountEmails(ctx, u)
	if err != nil {
		return err
	}
	purgeCtx := adminflag.WithPurgeActor(erasure_model.WithRequest(ctx, x.r.ID), x.doer, x.r.RequestedBy)
	if err := deleteUser(purgeCtx, u, x.r.DeleteContributions); err != nil {
		if _, gerr := user_model.GetUserByID(ctx, u.ID); !user_model.IsErrUserNotExist(gerr) {
			return err
		}
		// the account transaction committed; only upstream's post-commit work failed
		x.rep.Warnings = append(x.rep.Warnings, "authorized_keys: "+x.names.scrub(err.Error(), x.r.Pseudonym()))
	}
	x.rep.AccountDeleted = true
	x.rep.EmailsMapped = int64(len(emails))
	x.rep.Cleaners = erasure_model.CleanerNames()
	return nil
}

// erase runs step 4 for a user subject: Redact, then tracked time, cleaners and completion in one transaction.
func (x *runner) erase(ctx context.Context, deletedBefore bool) error {
	S, P := x.r.UserID, x.r.Pseudonym()
	if err := x.names.collect(ctx, S); err != nil {
		return err
	}
	x.rep.TokensLinkedOnly = x.names.markLinkedOnly(ctx)
	change, err := newChange(S, P, x.names)
	if err != nil {
		return err
	}
	x.redacted, x.digest, err = slithub_audit_model.Redact(ctx, x.r.ID, S, change)
	x.rep.AuditEventsPseudonymised = x.redacted
	if err != nil {
		return err
	}
	return x.complete(ctx, func(ctx context.Context) error {
		n, err := db.GetEngine(ctx).Where("user_id = ?", S).Delete(new(issues_model.TrackedTime))
		if err != nil {
			return err
		}
		x.rep.TrackedTimesRemoved = n
		if deletedBefore {
			if _, err := erasure_model.RunCleaners(ctx, S); err != nil {
				return err
			}
			x.rep.Cleaners = erasure_model.CleanerNames()
		}
		return nil
	})
}

// completeImported pseudonymises the imported rows (C2 4.4) and completes, in one transaction.
func (x *runner) completeImported(ctx context.Context) error {
	return x.complete(ctx, func(ctx context.Context) error {
		n, err := pseudonymiseImported(ctx, structs.GitServiceType(x.r.ServiceType), x.r.OriginalHost, x.r.OriginalAuthorID, x.r.Pseudonym())
		x.rep.ImportedRowsPseudonymised = n
		return err
	})
}

func (x *runner) complete(ctx context.Context, inTx func(ctx context.Context) error) error {
	if x.rep.Cleaners == nil {
		x.rep.Cleaners = erasure_model.CleanerNames()
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if inTx != nil {
			if err := inTx(ctx); err != nil {
				return err
			}
		}
		x.r.State, x.r.CompletedUnix, x.r.RedactionDigest = erasure_model.StateDone, timeutil.TimeStampNow(), x.digest
		x.r.SetReport(x.rep)
		after := map[string]any{"state": erasure_model.StateDone, "erasure_id": x.r.ID, "report": x.rep, "redaction_digest": x.digest}
		id, err := slithub_audit.RecordTxID(ctx, x.doer, ActionComplete, scopeOf(x.r, nil), map[string]any{"state": erasure_model.StateRunning}, after)
		if err != nil {
			return err
		}
		x.r.EndEventID = id
		if x.r.Kind == erasure_model.KindErase && x.r.SubjectType == erasure_model.SubjectUser {
			if err := erasure_model.ClearNames(ctx, x.r.UserID); err != nil {
				return err
			}
		}
		return erasure_model.UpdateCols(ctx, x.r, "state", "completed_unix", "report", "redaction_digest", "end_event_id")
	})
	if err == nil {
		Runs.WithLabelValues("complete").Inc() // C5 D17
	}
	return err
}

// irreversible compares the start counts with the counts now (C2 4.1).
func irreversible(ctx context.Context, r *erasure_model.Request, start *erasure_model.Counts, issuesDel, redacted int64) ([]erasure_model.Step, error) {
	steps := []erasure_model.Step{}
	if start == nil {
		start = &erasure_model.Counts{}
	}
	now, err := counts(ctx, r.UserID)
	if err != nil {
		return nil, err
	}
	add := func(name string, n int64) {
		if n > 0 {
			steps = append(steps, erasure_model.Step{Step: name, Count: n})
		}
	}
	if start.AccountExists && !now.AccountExists {
		add("account_deleted", 1)
	}
	if now.AccountExists {
		add("memberships_removed", start.Memberships-now.Memberships)
	}
	add("issues_deleted", issuesDel)
	add("audit_events_pseudonymised", redacted)
	if r.DeleteContributions {
		add("repositories_deleted", start.Repos-now.Repos)
		add("organisations_deleted", start.Orgs-now.Orgs)
		add("packages_deleted", start.Packages-now.Packages)
		if start.PasswdSet && now.AccountExists && !now.PasswdSet {
			add("password_blanked", 1)
		}
	}
	return steps, nil
}

// fail is the failure path: state failed, scrubbed failure text, irreversible, erasure_fail; the account stays blocked.
func (x *runner) fail(ctx context.Context, cause error) error {
	ctx = context.WithoutCancel(ctx)
	irr, err := irreversible(ctx, x.r, x.rep.Start, x.issuesDel, x.redacted)
	if err != nil {
		return err
	}
	return recordFail(ctx, x.doer, x.r, x.rep, irr, x.names.scrub(cause.Error(), x.r.Pseudonym()), x.digest)
}

// mergeSteps adds the new steps to the recorded ones; both count from the same start, so the larger count stays.
func mergeSteps(recorded, now []erasure_model.Step) []erasure_model.Step {
	merged := slices.Clone(now)
	for _, s := range recorded {
		i := slices.IndexFunc(merged, func(m erasure_model.Step) bool { return m.Step == s.Step })
		if i < 0 {
			merged = append(merged, s)
		} else {
			merged[i].Count = max(merged[i].Count, s.Count)
		}
	}
	return merged
}

// recordFail ends r as failed and never releases a block. A nil rep is an unreadable stored report: the column stays.
func recordFail(ctx context.Context, doer *user_model.User, r *erasure_model.Request, rep *erasure_model.Report, irr []erasure_model.Step, failure, digest string) error {
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := adminflag.Lock(ctx); err != nil {
			return err
		}
		cols := []string{"state", "failure", "redaction_digest", "completed_unix", "end_event_id"}
		if rep != nil {
			irr = mergeSteps(rep.Irreversible, irr)
			rep.Irreversible = irr
			r.SetReport(rep)
			cols = append(cols, "report")
		}
		r.State, r.Failure, r.RedactionDigest, r.CompletedUnix = erasure_model.StateFailed, failure, digest, timeutil.TimeStampNow()
		after := map[string]any{"state": erasure_model.StateFailed, "erasure_id": r.ID, "irreversible": irr, "redaction_digest": digest}
		id, err := slithub_audit.RecordTxID(ctx, doer, ActionFail, scopeOf(r, nil), map[string]any{"state": erasure_model.StateRunning}, after)
		if err != nil {
			return err
		}
		r.EndEventID = id
		return erasure_model.UpdateCols(ctx, r, cols...)
	})
	if err == nil {
		Runs.WithLabelValues("failed").Inc() // C5 D17
	}
	return err
}

// RunDue ends requests an earlier process left running and runs the pending requests that are due (cron task).
func RunDue(ctx context.Context, doer *user_model.User) error {
	if doer == nil {
		doer = user_model.NewGhostUser()
	}
	if err := recoverInterrupted(ctx, doer); err != nil {
		return err
	}
	due, err := erasure_model.DuePending(ctx, timeutil.TimeStampNow())
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range due {
		c, err := counts(ctx, r.UserID)
		if err != nil {
			return err
		}
		rep := r.GetReport()
		rep.Start = c
		r.SetReport(rep)
		r.StartedUnix = timeutil.TimeStampNow()
		if ok, err := erasure_model.Claim(ctx, r); err != nil {
			return err
		} else if !ok {
			continue
		}
		r.State = erasure_model.StateRunning
		if err := run(ctx, doer, r); err != nil {
			errs = append(errs, fmt.Errorf("erasure %d: %w", r.ID, err))
		}
	}
	if len(errs) > 0 {
		log.Warn("slithub_run_due_erasures: %v", errors.Join(errs...))
	}
	return nil
}

func recoverInterrupted(ctx context.Context, doer *user_model.User) error {
	start := timeutil.TimeStamp(setting.AppStartTime.Unix())
	stale, err := erasure_model.StaleRunning(ctx, start)
	if err != nil {
		return err
	}
	for _, r := range stale {
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			if err := adminflag.Lock(ctx); err != nil {
				return err
			}
			res, err := db.GetEngine(ctx).Exec("UPDATE slithub_erasure SET state = ? WHERE id = ? AND state = ? AND started_unix < ?", erasure_model.StateFailed, r.ID, erasure_model.StateRunning, start)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return err
			}
			n, digest, err := slithub_audit_model.RedactionDigest(ctx, r.ID)
			if err != nil {
				return err
			}
			failure := "interrupted: the process stopped while the request was running"
			rep, perr := r.ParseReport()
			irr, err := irreversible(ctx, r, rep.Start, 0, n)
			if err != nil {
				return err
			}
			if perr != nil {
				rep, failure = nil, "interrupted: the stored report is unreadable"
			}
			return recordFail(ctx, doer, r, rep, irr, failure, digest)
		}); err != nil {
			return err
		}
	}
	return nil
}

// pseudonymiseImported rewrites the five content tables' rows of one imported author (C2 4.4).
func pseudonymiseImported(ctx context.Context, t structs.GitServiceType, host string, authorID int64, pseudonym string) (int64, error) {
	if authorID <= 0 {
		return 0, errors.New("rule subject: an imported identity needs service_type, original_author_id above 0 and original_host")
	}
	var repos []*repo_model.Repository
	if err := db.GetEngine(ctx).Cols("id", "original_url").Where("original_service_type = ?", t).Find(&repos); err != nil {
		return 0, err
	}
	var ids []int64
	for _, r := range repos {
		if strings.EqualFold(r.GetOriginalURLHostname(), host) {
			ids = append(ids, r.ID)
		}
	}
	batch := int(registry.Int(registry.KeyErasureRedactBatchSize, registry.Scope{Kind: registry.ScopeInstance}))
	var total int64
	set := map[string]any{"original_author": pseudonym, "original_author_id": -1}
	for i := 0; i < len(ids); i += batch {
		chunk := ids[i:min(i+batch, len(ids))]
		byRepo := builder.And(builder.In("repo_id", chunk), builder.Eq{"original_author_id": authorID})
		byIssue := builder.And(builder.In("issue_id", builder.Select("id").From("issue").Where(builder.In("repo_id", chunk))), builder.Eq{"original_author_id": authorID})
		for _, q := range []struct {
			table string
			cond  builder.Cond
		}{{"issue", byRepo}, {"release", byRepo}, {"comment", byIssue}, {"review", byIssue}, {"reaction", byIssue}} {
			n, err := db.GetEngine(ctx).Table(q.table).Where(q.cond).Update(set)
			if err != nil {
				return total, err
			}
			total += n
		}
	}
	return total, nil
}
