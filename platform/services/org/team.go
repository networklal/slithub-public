// Copyright 2024 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org

import (
	"context"
	"errors"
	"fmt"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder" // slithub: BR-MIG-04-001
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"

	slithub_group "gitea.dev/services/slithub/group"       // slithub: BR-ORG-01-024
	slithub_migrator "gitea.dev/services/slithub/migrator" // slithub: BR-MIG-04-014
	slithub_ssoadmin "gitea.dev/services/slithub/ssoadmin" // slithub: BR-IAM-03-007
	slithub_teamrows "gitea.dev/services/slithub/teamrows" // slithub: BR-IAM-04-027

	"xorm.io/builder"

	slithub_branchrule_model "gitea.dev/models/slithub/branchrule" // slithub: BR-REPO-05-016
	"gitea.dev/models/slithub/serviceaccount"                      // slithub: BR-IAM-05-029
	slithub_audit "gitea.dev/services/slithub/audit"               // slithub: BR-GOV-02-001
)

// recordTeamAudit emits a team-related audit event scoped to the owning organization.
func recordTeamAudit(ctx context.Context, action audit_model.Action, team *organization.Team, metadata ...any) {
	audit.Record(ctx, action, audit.ScopeFromUserID(ctx, team.OrgID), metadata...)
}

// recordTeamMemberAudit emits a team membership audit event scoped to the
// owning organization.
func recordTeamMemberAudit(ctx context.Context, action audit_model.Action, team *organization.Team, member *user_model.User) {
	recordTeamAudit(ctx, action, team, "team", team.Name, "member", member.Name)
}

// NewTeam creates a record of new team.
// It's caller's responsibility to assign organization ID.
func NewTeam(ctx context.Context, t *organization.Team) (err error) {
	if len(t.Name) == 0 {
		return util.NewInvalidArgumentErrorf("empty team name")
	}

	if err = organization.IsUsableTeamName(t.Name); err != nil {
		return err
	}

	has, err := db.ExistByID[user_model.User](ctx, t.OrgID)
	if err != nil {
		return err
	}
	if !has {
		return organization.ErrOrgNotExist{ID: t.OrgID}
	}

	t.LowerName = strings.ToLower(t.Name)
	has, err = db.Exist[organization.Team](ctx, builder.Eq{
		"org_id":     t.OrgID,
		"lower_name": t.LowerName,
	})
	if err != nil {
		return err
	}
	if has {
		return organization.ErrTeamAlreadyExist{OrgID: t.OrgID, Name: t.LowerName}
	}

	if err = slithub_audit.ChangeTeam(ctx, t, func(ctx context.Context) error { // slithub: BR-GOV-02-001
		if err = db.Insert(ctx, t); err != nil {
			return err
		}

		// insert units for team
		if len(t.Units) > 0 {
			for _, unit := range t.Units {
				unit.TeamID = t.ID
			}
			if err = db.Insert(ctx, &t.Units); err != nil {
				return err
			}
		}

		// Add all repositories to the team if it has access to all of them.
		if t.IncludesAllRepositories {
			err = repo_service.AddAllRepositoriesToTeam(ctx, t)
			if err != nil {
				return fmt.Errorf("addAllRepositories: %w", err)
			}
		}

		if err := slithub_migrator.TeamCreated(ctx, t); err != nil { // slithub: BR-MIG-04-014
			return err // slithub: BR-MIG-04-014
		} // slithub: BR-MIG-04-014
		// Update organization number of teams.
		_, err = db.Exec(ctx, "UPDATE `user` SET num_teams=num_teams+1 WHERE id = ?", t.OrgID)
		return err
	}); err != nil {
		return err
	}

	return nil
}

// UpdateTeam updates information of team.
func UpdateTeam(ctx context.Context, t *organization.Team, authChanged, includeAllChanged bool) (err error) {
	if len(t.Name) == 0 {
		return util.NewInvalidArgumentErrorf("empty team name")
	}

	if len(t.Description) > 255 {
		t.Description = t.Description[:255]
	}

	if err = slithub_audit.ChangeTeam(ctx, t, func(ctx context.Context) error { // slithub: BR-GOV-02-001
		t.LowerName = strings.ToLower(t.Name)
		has, err := db.Exist[organization.Team](ctx, builder.Eq{
			"org_id":     t.OrgID,
			"lower_name": t.LowerName,
		}.And(builder.Neq{"id": t.ID}),
		)
		if err != nil {
			return err
		} else if has {
			return organization.ErrTeamAlreadyExist{OrgID: t.OrgID, Name: t.LowerName}
		}

		old, err := organization.GetTeamByID(ctx, t.ID) // slithub: BR-MIG-04-014
		if err != nil {                                 // slithub: BR-MIG-04-014
			return err // slithub: BR-MIG-04-014
		} // slithub: BR-MIG-04-014
		sess := db.GetEngine(ctx)
		if _, err = sess.ID(t.ID).Cols("name", "lower_name", "description",
			"can_create_org_repo", "authorize", "includes_all_repositories", "visibility").Update(t); err != nil {
			return fmt.Errorf("update: %w", err)
		}
		if err := slithub_migrator.TeamUpdated(ctx, t, old.CanCreateOrgRepo); err != nil { // slithub: BR-MIG-04-014
			return err // slithub: BR-MIG-04-014
		} // slithub: BR-MIG-04-014

		if authChanged {
			// update units for team
			for _, unit := range t.Units {
				unit.TeamID = t.ID
			}
			// Delete team-unit.
			if _, err := sess.
				Where("team_id=?", t.ID).
				Delete(new(organization.TeamUnit)); err != nil {
				return err
			}
			if len(t.Units) > 0 {
				if _, err = sess.Cols("org_id", "team_id", "type", "access_mode").Insert(&t.Units); err != nil {
					return err
				}
			}

			// Update access for team members if needed.
			repos, err := repo_model.GetTeamRepositories(ctx, &repo_model.SearchTeamRepoOptions{
				TeamID: t.ID,
			})
			if err != nil {
				return fmt.Errorf("GetTeamRepositories: %w", err)
			}

			for _, repo := range repos {
				if err = access_model.RecalculateTeamAccesses(ctx, repo, 0); err != nil {
					return fmt.Errorf("recalculateTeamAccesses: %w", err)
				}
			}
		}

		// Add all repositories to the team if it has access to all of them.
		if includeAllChanged && t.IncludesAllRepositories {
			err = repo_service.AddAllRepositoriesToTeam(ctx, t)
			if err != nil {
				return fmt.Errorf("addAllRepositories: %w", err)
			}
		}

		return nil
	}); err != nil {
		return err
	}

	if authChanged {
		recordTeamAudit(ctx, audit_model.OrganizationTeamPermission, t, "team", t.Name, "permission", t.AccessMode.ToString())
	}

	return nil
}

// DeleteTeam deletes given team.
// It's caller's responsibility to assign organization ID.
func DeleteTeam(ctx context.Context, t *organization.Team) error {
	if err := slithub_audit.ChangeTeam(ctx, t, func(ctx context.Context) error { // slithub: BR-GOV-02-001
		if err := t.LoadMembers(ctx); err != nil {
			return err
		}

		// update branch protections
		{
			protections := make([]*git_model.ProtectedBranch, 0, 10)
			err := db.GetEngine(ctx).In("repo_id",
				builder.Select("id").From("repository").Where(builder.Eq{"owner_id": t.OrgID})).
				Find(&protections)
			if err != nil {
				return fmt.Errorf("findProtectedBranches: %w", err)
			}
			for _, p := range protections {
				if err := git_model.RemoveTeamIDFromProtectedBranch(ctx, p, t.ID); err != nil {
					return err
				}
			}
			if err := slithub_branchrule_model.DeleteTeamEntries(ctx, t.ID); err != nil { // slithub: BR-REPO-05-016
				return err // slithub: BR-REPO-05-016
			} // slithub: BR-REPO-05-016
		}

		if err := repo_service.RemoveAllRepositoriesFromTeam(ctx, t); err != nil {
			return err
		}

		if err := slithub_migrator.TeamDeleted(ctx, t); err != nil { // slithub: BR-MIG-04-014
			return err // slithub: BR-MIG-04-014
		} // slithub: BR-MIG-04-014
		if err := db.DeleteBeans(ctx,
			&organization.Team{ID: t.ID},
			&organization.TeamUser{OrgID: t.OrgID, TeamID: t.ID},
			&organization.TeamUnit{TeamID: t.ID},
			&organization.TeamInvite{TeamID: t.ID},
			&issues_model.Review{Type: issues_model.ReviewTypeRequest, ReviewerTeamID: t.ID}, // batch delete the binding relationship between team and PR (request review from team)
		); err != nil {
			return err
		}

		if err := slithub_teamrows.DeleteTeam(ctx, t); err != nil { // slithub: BR-IAM-04-027
			return err // slithub: BR-IAM-04-027
		} // slithub: BR-IAM-04-027
		for _, tm := range t.Members {
			if err := removeInvalidOrgUser(ctx, t.OrgID, tm); err != nil {
				return err
			}
		}

		// Update organization number of teams.
		_, err := db.Exec(ctx, "UPDATE `user` SET num_teams=num_teams-1 WHERE id=?", t.OrgID)
		return err
	}); err != nil {
		return err
	}

	return nil
}

// errMemberLost ends a call in a transaction that the member event closed: that event reports no error to its caller. // slithub: BR-ORG-02-001
var errMemberLost = errors.New("the new team member was rolled back because an audit event could not be written") // slithub: BR-ORG-02-001

// AddTeamMember adds new membership of given team to given organization,
// the user will have membership to given organization automatically when needed.
func AddTeamMember(ctx context.Context, team *organization.Team, user *user_model.User) error {
	inTx := db.InTransaction(ctx) // slithub: BR-ORG-02-001
	if user_model.IsUserBlockedBy(ctx, user, team.OrgID) {
		return user_model.ErrBlockedUser
	}
	if err := slithub_placeholder_model.MayJoin(user); err != nil { // slithub: BR-MIG-04-001
		return err // slithub: BR-MIG-04-001
	} // slithub: BR-MIG-04-001
	if err := serviceaccount.MayJoin(ctx, user.ID, team.OrgID, 0); err != nil { // slithub: BR-IAM-05-029
		return err // slithub: BR-IAM-05-029
	} // slithub: BR-IAM-05-029

	isAlreadyMember, err := organization.IsTeamMember(ctx, team.OrgID, team.ID, user.ID)
	if err != nil || isAlreadyMember {
		return err
	}

	if err := organization.AddOrgUser(ctx, team.OrgID, user.ID); err != nil {
		return err
	}

	err = db.WithTx(ctx, func(ctx context.Context) error {
		// check in transaction
		isAlreadyMember, err = organization.IsTeamMember(ctx, team.OrgID, team.ID, user.ID)
		if err != nil || isAlreadyMember {
			return err
		}

		sess := db.GetEngine(ctx)

		if err := db.Insert(ctx, &organization.TeamUser{
			UID:    user.ID,
			OrgID:  team.OrgID,
			TeamID: team.ID,
		}); err != nil {
			return err
		} else if _, err := sess.Incr("num_members").ID(team.ID).Update(new(organization.Team)); err != nil {
			return err
		}

		team.NumMembers++
		return slithub_migrator.MemberAdded(ctx, team, user) // slithub: BR-MIG-04-014
	})
	if err != nil {
		return err
	}

	recordTeamMemberAudit(ctx, audit_model.OrganizationTeamMemberAdd, team, user)
	if inTx && !db.InTransaction(ctx) { // else the rejoin would commit on its own // slithub: BR-ORG-02-001
		return errMemberLost // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	if err := slithub_ssoadmin.Rejoin(ctx, team.OrgID, team.ID, user, AddTeamMember); err != nil { // slithub: BR-IAM-03-007
		return err // slithub: BR-IAM-03-007
	} // slithub: BR-IAM-03-007

	// this behaviour may spend much time so run it in a goroutine
	// FIXME: Update watch repos batchly
	if setting.Service.AutoWatchNewRepos {
		// Get team and its repositories.
		repos, err := repo_model.GetTeamRepositories(ctx, &repo_model.SearchTeamRepoOptions{
			TeamID: team.ID,
		})
		if err != nil {
			log.Error("GetTeamRepositories failed: %v", err)
		}
		if inTx { // slithub: BR-ORG-02-001
			if err != nil { // slithub: BR-ORG-02-001
				return err // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
			for _, repo := range repos { // in place: the watches commit or roll back with the membership // slithub: BR-ORG-02-001
				if err := repo_model.WatchRepoAuto(ctx, user, repo, true); errors.Is(err, user_model.ErrBlockedUser) { // slithub: BR-ORG-02-001
					log.Error("watch repo failed: %v", err) // slithub: BR-ORG-02-001
				} else if err != nil { // slithub: BR-ORG-02-001
					return err // slithub: BR-ORG-02-001
				} // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
			return nil // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001

		go func(repos []*repo_model.Repository) {
			for _, repo := range repos {
				if err = repo_model.WatchRepoAuto(graceful.GetManager().ShutdownContext(), user, repo, true); err != nil {
					log.Error("watch repo failed: %v", err)
				}
			}
		}(repos)
	}

	return nil
}

func removeTeamMember(ctx context.Context, team *organization.Team, user *user_model.User) error {
	e := db.GetEngine(ctx)
	isMember, err := organization.IsTeamMember(ctx, team.OrgID, team.ID, user.ID)
	if err != nil || !isMember {
		return err
	}

	// Check if the user to delete is the last member in owner team.
	if team.IsOwnerTeam() && team.NumMembers == 1 {
		return organization.ErrLastOrgOwner{UID: user.ID}
	}
	if team.IsOwnerTeam() { // slithub: BR-ORG-01-024
		if left, err := slithub_group.HumanOwnerLeft(ctx, team.OrgID, user); err != nil { // slithub: BR-ORG-01-024
			return err // slithub: BR-ORG-01-024
		} else if !left { // slithub: BR-ORG-01-024
			return organization.ErrLastOrgOwner{UID: user.ID} // slithub: BR-ORG-01-024
		} // slithub: BR-ORG-01-024
	} // slithub: BR-ORG-01-024

	team.NumMembers--

	repos, err := repo_model.GetTeamRepositories(ctx, &repo_model.SearchTeamRepoOptions{
		TeamID: team.ID,
	})
	if err != nil {
		return err
	}

	if _, err := e.Delete(&organization.TeamUser{
		UID:    user.ID,
		OrgID:  team.OrgID,
		TeamID: team.ID,
	}); err != nil {
		return err
	} else if _, err = e.
		ID(team.ID).
		Cols("num_members").
		Update(team); err != nil {
		return err
	}
	if err := slithub_migrator.MemberRemoved(ctx, team, user); err != nil { // slithub: BR-MIG-04-014
		return err // slithub: BR-MIG-04-014
	} // slithub: BR-MIG-04-014
	if err := slithub_teamrows.RemoveMember(ctx, team.ID, team.OrgID, user.ID); err != nil { // slithub: BR-IAM-04-027
		return err // slithub: BR-IAM-04-027
	} // slithub: BR-IAM-04-027

	// Delete access to team repositories. If any user or repo is missing, we can continue.
	for _, repo := range repos {
		if err := access_model.RecalculateUserAccess(ctx, repo, user.ID); err != nil && !errors.Is(err, util.ErrNotExist) {
			return err
		}

		// Remove watches from now inaccessible
		if err := repo_service.ReconsiderWatches(ctx, repo, user); err != nil && !errors.Is(err, util.ErrNotExist) {
			return err
		}

		// Remove issue assignments from now inaccessible
		if err := repo_service.ReconsiderRepoIssuesAssignee(ctx, repo, user); err != nil && !errors.Is(err, util.ErrNotExist) {
			return err
		}
	}

	return removeInvalidOrgUser(ctx, team.OrgID, user)
}

func removeInvalidOrgUser(ctx context.Context, orgID int64, user *user_model.User) error {
	// Check if the user is a member of any team in the organization.
	if count, err := db.GetEngine(ctx).Count(&organization.TeamUser{
		UID:   user.ID,
		OrgID: orgID,
	}); err != nil {
		return err
	} else if count == 0 {
		org, err := organization.GetOrgByID(ctx, orgID)
		if err != nil {
			return err
		}

		return RemoveOrgUser(ctx, org, user)
	}
	return nil
}

// RemoveTeamMember removes member from given team of given organization.
func RemoveTeamMember(ctx context.Context, team *organization.Team, user *user_model.User) error {
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return removeTeamMember(ctx, team, user)
	}); err != nil {
		return err
	}

	recordTeamMemberAudit(ctx, audit_model.OrganizationTeamMemberRemove, team, user)

	return nil
}
