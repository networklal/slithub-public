// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"context"
	"errors"
	"slices"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_environment_model "gitea.dev/models/slithub/environment"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_mergerule_model "gitea.dev/models/slithub/mergerule"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	slithub_share "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/base"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/internal/rolexpiry"
	slithub_mail "gitea.dev/services/slithub/mail"

	"xorm.io/builder"
)

const pageSize = 100 // batch of the run, not a tunable

var instance = registry.Scope{Kind: registry.ScopeInstance}

// RunDue is the cron task slithub_invitations (BR-ORG-02-005 #1, #2, Rule 3; 4.2): reminders, day-90 deletion,
// access expiry and its notice, expired shares, and the orphan sweep.
func RunDue(ctx context.Context, doer *user_model.User) error {
	if err := runInvitations(ctx, doer); err != nil {
		return err
	}
	if err := runExpiries(ctx, doer); err != nil {
		return err
	}
	if err := runExpiredShares(ctx, doer); err != nil {
		return err
	}
	return sweepOrphans(ctx)
}

func thresholds() []int64 {
	ts := make([]int64, 0, len(registry.InviteReminderKeys))
	for _, k := range registry.InviteReminderKeys {
		ts = append(ts, registry.Int(k, instance))
	}
	slices.Sort(ts)
	return ts
}

func invitationScope(ctx context.Context, inv *slithub_share.Invitation) (audit_model.EntityRef, string) {
	if inv.Kind == slithub_share.KindRepo {
		if r, err := repo_model.GetRepositoryByID(ctx, inv.RepoID); err == nil {
			return audit.ScopeFromRepository(r), r.FullName()
		}
		return audit.ScopeFromUserID(ctx, inv.OrgID), ""
	}
	name := ""
	if t, err := organization.GetTeamByID(ctx, inv.TeamID); err == nil {
		name = t.Name
		if o, err := organization.GetOrgByID(ctx, t.OrgID); err == nil {
			name = o.Name + " / " + t.Name
		}
	}
	return audit.ScopeFromUserID(ctx, inv.OrgID), name
}

func runInvitations(ctx context.Context, doer *user_model.User) error {
	now := time.Now().Unix()
	deleteAfter := registry.Int(registry.KeyInviteDeleteDays, instance) * daySecs
	ts := thresholds()
	var after int64
	for {
		rows, err := slithub_share.InvitationsAfter(ctx, after, pageSize)
		if err != nil {
			return err
		}
		for _, inv := range rows {
			after = inv.ID
			age := now - inv.CreatedUnix
			scope, name := invitationScope(ctx, inv)
			if age >= deleteAfter {
				if err := db.WithTx(ctx, func(ctx context.Context) error {
					return deleteInvitationTx(ctx, doer, inv, scope, "unaccepted")
				}); err != nil {
					return err
				}
				continue
			}
			passed := 0
			for _, d := range ts {
				if age >= d*daySecs {
					passed++
				}
			}
			if passed <= inv.RemindersSent {
				continue
			}
			if _, err := user_model.GetUserByEmail(ctx, inv.Email); err == nil {
				continue // registered meanwhile: no reminder
			} else if !user_model.IsErrUserNotExist(err) {
				return err
			}
			token, teamHash := "", ""
			if inv.Kind == slithub_share.KindRepo {
				token = util.CryptoRandomString(tokenLen)
				h := slithub_share.HashToken(token)
				inv.TokenHash = &h
			} else {
				has, err := db.GetEngine(ctx).ID(inv.TeamInviteID).Exist(new(organization.TeamInvite))
				if err != nil {
					return err
				}
				if !has {
					continue
				}
				// only the hash is stored, so a reminder carries a new token and the earlier link ends (A-488 R2)
				token = util.CryptoRandomString(tokenLen)
				teamHash = base.EncodeSha256(token)
			}
			inv.RemindersSent = passed
			if err := db.WithTx(ctx, func(ctx context.Context) error {
				if teamHash != "" {
					if _, err := db.GetEngine(ctx).ID(inv.TeamInviteID).Cols("token").Update(&organization.TeamInvite{Token: teamHash}); err != nil {
						return err
					}
				}
				return slithub_share.UpdateReminder(ctx, inv)
			}); err != nil {
				return err
			}
			inviter := ""
			if u, err := user_model.GetUserByID(ctx, inv.InviterID); err == nil {
				inviter = u.DisplayName()
			}
			sendInvitation(ctx, inv, token, name, inviter, true)
		}
		if len(rows) < pageSize {
			return nil
		}
	}
}

func runExpiries(ctx context.Context, doer *user_model.User) error {
	now := time.Now().Unix()
	notice := registry.Int(registry.KeyInviteExpiryNoticeDays, instance) * daySecs
	es, err := slithub_share.AllExpiries(ctx)
	if err != nil {
		return err
	}
	for _, e := range es {
		if e.ExpiresUnix <= now {
			if err := expire(ctx, doer, e); err != nil {
				log.Warn("slithub access expiry %d kept: %v", e.ID, err)
			}
			continue
		}
		if notice > 0 && e.NotifiedUnix == 0 && e.ExpiresUnix-now <= notice {
			u, err := user_model.GetUserByID(ctx, e.UserID)
			if err != nil {
				continue
			}
			if err := slithub_mail.SendUser(ctx, u, tplAccessNotes, "slithub.invite.expiry_notice_subject", map[string]any{
				"DisplayName": u.DisplayName(), "Date": DateOf(e.ExpiresUnix), "SubjectArg": DateOf(e.ExpiresUnix),
			}); err != nil {
				log.Error("slithub access expiry notice %d: %v", e.ID, err)
				continue
			}
			if err := slithub_share.MarkNotified(ctx, e.ID, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// expire removes the access of one expiry row; a removal upstream refuses (last owner) keeps the row.
func expire(ctx context.Context, doer *user_model.User, e *slithub_share.AccessExpiry) error {
	u, err := user_model.GetUserByID(ctx, e.UserID)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return slithub_share.DeleteExpiry(ctx, e.ID)
		}
		return err
	}
	fields := map[string]any{"user_id": u.ID, "kind": e.Kind, "target_id": e.TargetID, "expires_at": DateOf(e.ExpiresUnix)}
	if e.Kind == slithub_share.KindTeam {
		team, err := organization.GetTeamByID(ctx, e.TargetID)
		if err != nil {
			return err
		}
		org, err := organization.GetOrgByID(ctx, team.OrgID)
		if err != nil {
			return err
		}
		return db.WithTx(ctx, func(ctx context.Context) error {
			if team.IsMember(ctx, u.ID) {
				if err := org_service.RemoveTeamMember(ctx, team, u); err != nil {
					return err
				}
			}
			if err := slithub_share.DeleteExpiry(ctx, e.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, doer, ActionAccessExpire, audit.ScopeFromUser(org.AsUser()), fields, map[string]any{"user_id": u.ID, "removed": true})
		})
	}
	repo, err := repo_model.GetRepositoryByID(ctx, e.TargetID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if rolexpiry.ExpireCollaboratorRole == nil { // fail closed: without the role hook nothing changes (X15-11 (e))
			return errors.New("invite: role expiry hook not set")
		}
		deleteCollab := func(ctx context.Context) error { return repo_service.DeleteCollaboration(ctx, repo, u) }
		isCollab, removed, err := rolexpiry.ExpireCollaboratorRole(ctx, doer, repo, u, deleteCollab)
		if err != nil {
			return err
		}
		if isCollab && !removed {
			if err := repo_service.DeleteCollaboration(ctx, repo, u); err != nil {
				return err
			}
		}
		if err := slithub_share.DeleteExpiry(ctx, e.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionAccessExpire, audit.ScopeFromRepository(repo), fields, map[string]any{"user_id": u.ID, "removed": true})
	})
}

func runExpiredShares(ctx context.Context, doer *user_model.User) error {
	shares, err := slithub_share.ExpiredShares(ctx)
	if err != nil {
		return err
	}
	for _, s := range shares {
		scope := audit.ScopeFromUserID(ctx, s.TargetID)
		if s.Kind == slithub_share.KindRepo {
			if r, err := repo_model.GetRepositoryByID(ctx, s.TargetID); err == nil {
				scope = audit.ScopeFromRepository(r)
			}
		}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			if err := slithub_share.DeleteShareByID(ctx, s.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, doer, ActionShareDelete, scope, shareFields(s), map[string]any{"reason": "expired"})
		}); err != nil {
			return err
		}
	}
	return nil
}

// sweepOrphans deletes rows whose team, repository or organisation no longer exists (data inventory I-S31a to
// I-S31c); no audit, the deletion of the object was audited by its owner. It also sweeps what stays after its owner
// in slithub_ip_allow, slithub_placeholder_membership, slithub_approval_rule_approver, slithub_deployment_review and
// review (contract W19-CLEAN part C).
func sweepOrphans(ctx context.Context) error {
	e := db.GetEngine(ctx)
	notIn := func(col, table string) builder.Cond { return builder.NotIn(col, builder.Select("id").From(table)) }
	teamGone := builder.Eq{"kind": slithub_share.KindTeam}.And(notIn("team_id", "team"))
	dels := []struct {
		bean any
		cond builder.Cond
	}{
		{new(organization.TeamInvite), builder.In("id", builder.Select("team_invite_id").From("slithub_invitation").Where(teamGone))},
		{new(slithub_share.Invitation), teamGone},
		{new(slithub_share.Invitation), builder.Eq{"kind": slithub_share.KindRepo}.And(notIn("repo_id", "repository"))},
		{new(slithub_share.Invitation), builder.Gt{"org_id": 0}.And(notIn("org_id", "`user`"))},
		{new(slithub_share.AccessExpiry), builder.Eq{"kind": slithub_share.KindTeam}.And(notIn("target_id", "team"))},
		{new(slithub_share.AccessExpiry), builder.Eq{"kind": slithub_share.KindRepo}.And(notIn("target_id", "repository"))},
		{new(slithub_share.Share), builder.Eq{"kind": slithub_share.KindRepo}.And(notIn("target_id", "repository"))},
		{new(slithub_share.Share), builder.Eq{"kind": slithub_share.KindGroup}.And(notIn("target_id", "`user`"))},
		{new(slithub_share.Share), builder.Gt{"group_id": 0}.And(notIn("group_id", "`user`"))},
		{new(slithub_share.SharePolicy), builder.Gt{"org_id": 0}.And(notIn("org_id", "`user`"))},
		// owner_id 0 is the list of the instance, team_id 0 a row of a user: both stay
		{new(slithub_ipallow_model.Entry), builder.Gt{"owner_id": 0}.And(notIn("owner_id", "`user`"))},  // BR-ORG-04-018
		{new(slithub_placeholder_model.Membership), notIn("repo_id", "repository")},                     // BR-MIG-04-001
		{new(slithub_mergerule_model.Approver), builder.Gt{"team_id": 0}.And(notIn("team_id", "team"))}, // BR-CR-04-008

		{new(slithub_environment_model.Review), builder.Expr("NOT EXISTS (SELECT 1 FROM action_run WHERE action_run.id = slithub_deployment_review.run_id)")}, // BR-PLANS-01-011
		// NFR-020; this table and the one above can be large with their owners, so this form uses the index of the owner ID
		{new(issues_model.Review), builder.Expr("NOT EXISTS (SELECT 1 FROM issue WHERE issue.id = review.issue_id)")},
	}
	var total int64
	for _, d := range dels {
		n, err := e.Where(d.cond).Delete(d.bean)
		if err != nil {
			return err
		}
		total += n
	}
	if total > 0 {
		log.Info("slithub invitations: swept %d orphan rows", total)
	}
	return nil
}
