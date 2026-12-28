// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package outside holds the business rules of outside collaborators (contract S32 sections 4.5 to 4.7,
// BR-IAM-04-024): converting a member to an outside collaborator and back, and reinstating a former member or
// collaborator from the access snapshot taken at removal. Every function takes the doer and checks permission
// itself; every change is audited in its transaction (R8).
package outside

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_outside_model "gitea.dev/models/slithub/outside"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/role/rolecond"
	slithub_share_model "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/convert"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_role "gitea.dev/services/slithub/role"
	slithub_teamrows "gitea.dev/services/slithub/teamrows"

	"xorm.io/builder"
)

// Audit actions (contract S32 section 3).
var (
	ActionMemberConvertOutside  = audit_model.Define("member_convert_outside", "Converted a member to an outside collaborator in {scope}.")
	ActionOutsideConvertMember  = audit_model.Define("outside_convert_member", "Converted an outside collaborator to a member in {scope}.")
	ActionMemberReinstate       = audit_model.Define("member_reinstate", "Reinstated a former member in {scope}.")
	ActionCollaboratorReinstate = audit_model.Define("collaborator_reinstate", "Reinstated a former collaborator in {scope}.")
)

func refuse(kind error, object, rule, format string, args ...any) error {
	return util.ErrorWrap(kind, "%s: rule %s: %s", object, rule, fmt.Sprintf(format, args...))
}

var (
	errAuditor        = refuse(util.ErrPermissionDenied, "user", "auditor_class", "an auditor cannot change roles")
	errOwner          = refuse(util.ErrPermissionDenied, "member", "owner", "only organisation owners convert members")
	errNotMember      = refuse(util.ErrUnprocessableContent, "member", "member", "the user is not a member of this organisation")
	errOwnerMember    = refuse(util.ErrUnprocessableContent, "member", "owner_member", "remove the user from the Owners team first")
	errReposRequired  = refuse(util.ErrUnprocessableContent, "repositories", "required", "choose at least one repository")
	errPermissionEnum = refuse(util.ErrUnprocessableContent, "permission", "enum", "one of read, write, admin")
	errNotOutside     = refuse(util.ErrUnprocessableContent, "user", "outside", "the user is not an outside collaborator of this organisation")
	errTeamsRequired  = refuse(util.ErrUnprocessableContent, "teams", "required", "choose at least one team")
	errUserActive     = refuse(util.ErrUnprocessableContent, "user", "active", "the account is not active")
	errAuditorHolder  = refuse(util.ErrUnprocessableContent, "user", "auditor_class", "an auditor cannot hold a role")
	errSnapshotAbsent = util.ErrorWrap(util.ErrNotExist, "snapshot not found")
	errListFormer     = refuse(util.ErrPermissionDenied, "collaborator", "assign_roles", "you may not list former collaborators here")
	errReinstate      = refuse(util.ErrPermissionDenied, "collaborator", "assign_roles", "you may not reinstate collaborators here")
)

var permissionModes = map[string]perm.AccessMode{"": perm.AccessModeRead, "read": perm.AccessModeRead, "write": perm.AccessModeWrite, "admin": perm.AccessModeAdmin}

// mayOwn refuses the auditor class first, then everyone who is neither organisation owner nor site administrator.
func mayOwn(ctx context.Context, doer *user_model.User, orgID int64) error {
	if doer == nil || doer.ID <= 0 {
		return errOwner
	}
	if slithub_role_model.IsAuditor(ctx, doer) {
		return errAuditor
	}
	if doer.IsAdmin {
		return nil
	}
	ok, err := organization.IsOrganizationOwner(ctx, orgID, doer.ID)
	if err != nil {
		return err
	}
	if !ok {
		return errOwner
	}
	return nil
}

func orgCollaborations(ctx context.Context, orgID, uid int64) ([]*repo_model.Collaboration, error) {
	rows := make([]*repo_model.Collaboration, 0)
	return rows, db.GetEngine(ctx).Where(builder.Eq{"user_id": uid}.And(builder.In("repo_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": orgID})))).
		OrderBy("repo_id").Find(&rows)
}

func collabFields(cs []*repo_model.Collaboration) []map[string]any {
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		out = append(out, map[string]any{"repo_id": c.RepoID, "mode": c.Mode.ToString()})
	}
	return out
}

// ConvertToOutside removes a member from the organisation and leaves collaborations on the selected repositories
// only, with one permission (024 #1).
func ConvertToOutside(ctx context.Context, doer *user_model.User, org *organization.Organization, u *user_model.User, repoNames []string, permission string) error {
	if err := mayOwn(ctx, doer, org.ID); err != nil {
		return err
	}
	member, err := organization.IsOrganizationMember(ctx, org.ID, u.ID)
	if err != nil {
		return err
	}
	if !member {
		return errNotMember
	}
	if owner, err := organization.IsOrganizationOwner(ctx, org.ID, u.ID); err != nil {
		return err
	} else if owner {
		return errOwnerMember
	}
	if len(repoNames) == 0 {
		return errReposRequired
	}
	mode, ok := permissionModes[strings.ToLower(strings.TrimSpace(permission))]
	if !ok {
		return errPermissionEnum
	}
	selected := make([]*repo_model.Repository, 0, len(repoNames))
	ids := make([]int64, 0, len(repoNames))
	for _, n := range repoNames {
		r, err := repo_model.GetRepositoryByName(ctx, org.ID, strings.TrimSpace(n))
		if err != nil {
			if repo_model.IsErrRepoNotExist(err) {
				return refuse(util.ErrUnprocessableContent, "repositories", "exists", "repository %s not found in this organisation", n)
			}
			return err
		}
		if !slices.Contains(ids, r.ID) {
			selected, ids = append(selected, r), append(ids, r.ID)
		}
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		teams, err := organization.GetUserOrgTeams(ctx, org.ID, u.ID)
		if err != nil {
			return err
		}
		teamIDs := make([]int64, 0, len(teams))
		for _, t := range teams {
			teamIDs = append(teamIDs, t.ID)
		}
		// The organisation-scope rows are read before the removal, whose hook deletes them with their role_unassign
		// (X15-04); they stay listed in the member_convert_outside metadata.
		orgRows := make([]*slithub_role_model.Assignment, 0)
		if err := db.GetEngine(ctx).Where(builder.Eq{"principal_type": slithub_role_model.PrincipalUser, "principal_id": u.ID,
			"target_type": slithub_role_model.ScopeOrg, "target_id": org.ID}).OrderBy("id").Find(&orgRows); err != nil {
			return err
		}
		roles := make([]map[string]any, 0, len(orgRows))
		for _, a := range orgRows {
			roles = append(roles, map[string]any{"target_type": a.TargetType, "target_id": a.TargetID, "role_key": a.RoleKey, "role_id": a.RoleID})
		}
		if err := org_service.RemoveOrgUser(ctx, org, u); err != nil { // takes the member snapshot (4.7)
			return err
		}
		rows := make([]*slithub_role_model.Assignment, 0)
		cond := builder.Eq{"principal_type": slithub_role_model.PrincipalUser, "principal_id": u.ID}.And(builder.Or(
			builder.Eq{"target_type": slithub_role_model.ScopeOrg, "target_id": org.ID},
			builder.Eq{"target_type": slithub_role_model.ScopeRepo}.And(builder.In("target_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": org.ID}))).
				And(builder.NotIn("target_id", ids))))
		if err := db.GetEngine(ctx).Where(cond).Find(&rows); err != nil {
			return err
		}
		for _, a := range rows {
			roles = append(roles, map[string]any{"target_type": a.TargetType, "target_id": a.TargetID, "role_key": a.RoleKey, "role_id": a.RoleID})
			if err := slithub_role_model.DeleteAssignmentByID(ctx, a.ID); err != nil {
				return err
			}
			if err := slithub_audit.RecordTx(ctx, doer, slithub_teamrows.ActionRoleUnassign, audit.ScopeFromUserID(ctx, org.ID),
				map[string]any{"target_type": a.TargetType, "target_id": a.TargetID, "principal_type": a.PrincipalType, "principal_id": a.PrincipalID},
				map[string]any{"role": "none"}); err != nil {
				return err
			}
		}
		paths, err := remainingOrgPaths(ctx, doer, org, u)
		if err != nil {
			return err
		}
		if len(paths) > 0 {
			return refuse(util.ErrAlreadyExist, "user", "org_wide_access", "%s keeps organisation-wide access through %s; remove it first", u.Name, strings.Join(paths, ", "))
		}
		cs, err := orgCollaborations(ctx, org.ID, u.ID)
		if err != nil {
			return err
		}
		for _, c := range cs {
			if slices.Contains(ids, c.RepoID) {
				continue
			}
			r, err := repo_model.GetRepositoryByID(ctx, c.RepoID)
			if err != nil {
				return err
			}
			if err := repo_service.DeleteCollaboration(ctx, r, u); err != nil {
				return err
			}
		}
		out := make([]map[string]any, 0, len(selected))
		for _, r := range selected {
			if err := repo_service.AddOrUpdateCollaborator(ctx, r, u, mode); err != nil {
				return err
			}
			out = append(out, map[string]any{"id": r.ID, "mode": mode.ToString()})
		}
		if err := slithub_outside_model.MarkConverted(ctx, org.ID, u.ID, ids); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionMemberConvertOutside, audit.ScopeFromUserID(ctx, org.ID),
			map[string]any{"user_id": u.ID, "teams": teamIDs, "roles": roles}, map[string]any{"user_id": u.ID, "repositories": out})
	})
}

// remainingOrgPaths lists the paths that still give u access to the whole organisation after its member rows are
// gone (X13-13, contract X13b section 2 Reading): organisation-scope role rows on org or an ancestor through any
// principal, active group shares of org or an ancestor whose receiving group holds u, and ancestor groups u is a
// member of. A receiving group doer may not see is not named (BR-ORG-02-027).
func remainingOrgPaths(ctx context.Context, doer *user_model.User, org *organization.Organization, u *user_model.User) ([]string, error) {
	var paths []string
	rows, err := slithub_role_model.OrgAssignments(ctx, org.ID, u.ID)
	if err != nil {
		return nil, err
	}
	for _, a := range rows {
		paths = append(paths, fmt.Sprintf("%s:%d", a.PrincipalType, a.PrincipalID))
	}
	// D-148: an organisation-scope directory-group row no longer reaches the user once he left the organisation, but
	// it returns with any new membership (a sign-in sync, a team), so the binding still refuses the conversion.
	dirRows := make([]*slithub_role_model.Assignment, 0)
	if err := db.GetEngine(ctx).Where(builder.Eq{"principal_type": slithub_role_model.PrincipalDirGroup, "target_type": slithub_role_model.ScopeOrg}.
		And(builder.In("target_id", append([]int64{org.ID}, grouptree.Ancestors(org.ID)...))).
		And(builder.In("principal_id", rolecond.DirGroupsOf(u.ID)))).OrderBy("id").Find(&dirRows); err != nil {
		return nil, err
	}
	for _, a := range dirRows {
		if p := fmt.Sprintf("%s:%d", a.PrincipalType, a.PrincipalID); !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	shares, err := slithub_share_model.ActiveShares(ctx, slithub_share_model.KindGroup, append([]int64{org.ID}, grouptree.Ancestors(org.ID)...)...)
	if err != nil {
		return nil, err
	}
	for _, sh := range shares {
		k, err := slithub_share_model.GroupRoleKey(ctx, u, sh.GroupID)
		if err != nil {
			return nil, err
		}
		if k != "" {
			name := "a group you cannot see"
			if g, err := user_model.GetUserByID(ctx, sh.GroupID); err == nil && organization.HasOrgOrUserVisible(ctx, g, doer) {
				name = g.Name
			}
			paths = append(paths, "share:"+name)
		}
	}
	for _, id := range grouptree.Ancestors(org.ID) {
		member, err := organization.IsOrganizationMember(ctx, id, u.ID)
		if err != nil {
			return nil, err
		}
		if member {
			paths = append(paths, "parent:"+groupName(ctx, id))
		}
	}
	return paths, nil
}

func groupName(ctx context.Context, id int64) string {
	g, err := user_model.GetUserByID(ctx, id)
	if err != nil {
		return fmt.Sprint(id)
	}
	return g.Name
}

// ConvertToMember adds an outside collaborator to the teams and removes the collaborations those teams reach
// (024 "and from member", #4).
func ConvertToMember(ctx context.Context, doer *user_model.User, org *organization.Organization, u *user_model.User, teamIDs []int64) error {
	if err := mayOwn(ctx, doer, org.ID); err != nil {
		return err
	}
	member, err := organization.IsOrganizationMember(ctx, org.ID, u.ID)
	if err != nil {
		return err
	}
	cs, err := orgCollaborations(ctx, org.ID, u.ID)
	if err != nil {
		return err
	}
	if member || len(cs) == 0 {
		return errNotOutside
	}
	if !u.IsActive {
		return errUserActive
	}
	if len(teamIDs) == 0 {
		return errTeamsRequired
	}
	teams := make([]*organization.Team, 0, len(teamIDs))
	for _, id := range teamIDs {
		t, err := organization.GetTeamByID(ctx, id)
		if err != nil && !organization.IsErrTeamNotExist(err) {
			return err
		}
		if t == nil || t.OrgID != org.ID {
			return refuse(util.ErrUnprocessableContent, "teams", "exists", "team %d not found in this organisation", id)
		}
		teams = append(teams, t)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		names := make([]string, 0, len(teams))
		for _, t := range teams {
			if err := org_service.AddTeamMember(ctx, t, u); err != nil {
				return err
			}
			names = append(names, t.Name)
		}
		removed := make([]*repo_model.Collaboration, 0)
		for _, c := range cs {
			reached := false
			for _, t := range teams {
				if t.IncludesAllRepositories || organization.HasTeamRepo(ctx, org.ID, t.ID, c.RepoID) {
					reached = true
					break
				}
			}
			if !reached {
				continue
			}
			r, err := repo_model.GetRepositoryByID(ctx, c.RepoID)
			if err != nil {
				return err
			}
			if err := repo_service.DeleteCollaboration(ctx, r, u); err != nil {
				return err
			}
			removed = append(removed, c)
		}
		return slithub_audit.RecordTx(ctx, doer, ActionOutsideConvertMember, audit.ScopeFromUserID(ctx, org.ID),
			map[string]any{"user_id": u.ID, "collaborations": collabFields(cs)},
			map[string]any{"user_id": u.ID, "teams": names, "removed_collaborations": collabFields(removed)})
	})
}

// ReinstateMember restores the member snapshot exactly: teams that still exist, S29 rows, collaborations with
// their mode, watches; collaborations a conversion added and the snapshot does not hold are removed (024 Rule 1).
func ReinstateMember(ctx context.Context, doer *user_model.User, org *organization.Organization, u *user_model.User) error {
	if err := mayOwn(ctx, doer, org.ID); err != nil {
		return err
	}
	s, err := slithub_outside_model.GetSnapshot(ctx, slithub_outside_model.KindMember, org.ID, 0, u.ID)
	if err != nil {
		return err
	}
	if s == nil {
		return errSnapshotAbsent
	}
	if !u.IsActive {
		return errUserActive
	}
	d, err := s.Parse()
	if err != nil {
		return err
	}
	if len(d.Roles) > 0 && slithub_role_model.IsAuditor(ctx, u) {
		return errAuditorHolder
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := orgCollaborations(ctx, org.ID, u.ID)
		if err != nil {
			return err
		}
		for _, id := range d.Teams {
			t, err := organization.GetTeamByID(ctx, id)
			if err != nil || t.OrgID != org.ID {
				continue // the team is gone
			}
			if err := org_service.AddTeamMember(ctx, t, u); err != nil {
				return err
			}
		}
		for _, r := range d.Roles {
			if r.TargetType == slithub_role_model.ScopeRepo && !inOrg(ctx, r.TargetID, org.ID) {
				continue // the repository left the organisation or is gone (X12a 4.9)
			}
			if _, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
				TargetType: r.TargetType, TargetID: r.TargetID, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: u.ID,
				RoleKey: r.RoleKey, RoleID: r.RoleID, CreatedBy: doer.ID,
			}); err != nil {
				return err
			}
		}
		kept := make([]int64, 0, len(d.Collaborations))
		for _, c := range d.Collaborations {
			r, err := repo_model.GetRepositoryByID(ctx, c.RepoID)
			if err != nil || r.OwnerID != org.ID {
				continue // the repository is gone or left the organisation (X12a 4.9)
			}
			if err := repo_service.AddOrUpdateCollaborator(ctx, r, u, perm.AccessMode(c.Mode)); err != nil {
				return err
			}
			kept = append(kept, c.RepoID)
		}
		for _, id := range d.AddedRepoIDs {
			if slices.Contains(kept, id) {
				continue
			}
			if !inOrg(ctx, id, org.ID) {
				continue // the repository left the organisation: its collaboration belongs to the new owner (X15-12)
			}
			r, err := repo_model.GetRepositoryByID(ctx, id)
			if err != nil {
				continue
			}
			if ok, err := repo_model.IsCollaborator(ctx, id, u.ID); err != nil {
				return err
			} else if ok {
				if err := repo_service.DeleteCollaboration(ctx, r, u); err != nil {
					return err
				}
			}
		}
		watches := make([]int64, 0, len(d.Watches))
		for _, id := range d.Watches {
			if inOrg(ctx, id, org.ID) {
				watches = append(watches, id)
			}
		}
		if err := rewatch(ctx, u, watches); err != nil {
			return err
		}
		if err := slithub_outside_model.DeleteSnapshot(ctx, s.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionMemberReinstate, audit.ScopeFromUserID(ctx, org.ID),
			map[string]any{"user_id": u.ID, "collaborations": collabFields(before)}, map[string]any{"user_id": u.ID, "snapshot": d})
	})
}

// inOrg reports whether repository repoID exists and belongs to organisation orgID, the set the snapshot records
// (X12a 4.9); a lookup error gives false.
func inOrg(ctx context.Context, repoID, orgID int64) bool {
	r, err := repo_model.GetRepositoryByID(ctx, repoID)
	return err == nil && r.OwnerID == orgID
}

func rewatch(ctx context.Context, u *user_model.User, repoIDs []int64) error {
	for _, id := range repoIDs {
		r, err := repo_model.GetRepositoryByID(ctx, id)
		if err != nil {
			continue
		}
		if err := repo_model.WatchRepoAuto(ctx, u, r, true); err != nil && !errors.Is(err, user_model.ErrBlockedUser) {
			return err
		}
	}
	return nil
}

func snapshotOrg(ctx context.Context, repo *repo_model.Repository) (int64, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return 0, err
	}
	if repo.Owner.IsOrganization() {
		return repo.OwnerID, nil
	}
	return 0, nil
}

// SnapshotCollaborator stores the access of u on repo before a removal (the S29 delete handlers call it).
func SnapshotCollaborator(ctx context.Context, repo *repo_model.Repository, u *user_model.User) error {
	return slithub_outside_model.SnapshotCollaborator(ctx, repo, u.ID)
}

// RemoveCollaborator snapshots, clears the role row and deletes the collaboration in one transaction (4.2).
func RemoveCollaborator(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User) error {
	if !slithub_role.CanAssign(ctx, doer, slithub_role.RepoScope(repo)) {
		return errReinstate
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		// X13-25: no removal above the doer's own role; read inside the transaction that deletes the row (X15-12)
		if err := slithub_role.CheckRemovable(ctx, doer, repo, u); err != nil {
			return err
		}
		if err := SnapshotCollaborator(ctx, repo, u); err != nil {
			return err
		}
		if _, _, err := slithub_role.ClearCollaboratorRole(ctx, doer, repo, u, nil); err != nil {
			return err
		}
		return repo_service.DeleteCollaboration(ctx, repo, u)
	})
}

// ReinstateCollaborator restores the collaborator snapshot through S29's SetCollaboratorRole, so a delegated doer
// cannot restore a role above his own (024 #2).
func ReinstateCollaborator(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User) error {
	if slithub_role_model.IsAuditor(ctx, doer) {
		return errAuditor
	}
	if !slithub_role.CanAssign(ctx, doer, slithub_role.RepoScope(repo)) {
		return errReinstate
	}
	orgID, err := snapshotOrg(ctx, repo)
	if err != nil {
		return err
	}
	s, err := slithub_outside_model.GetSnapshot(ctx, slithub_outside_model.KindCollaborator, orgID, repo.ID, u.ID)
	if err != nil {
		return err
	}
	if s == nil {
		return errSnapshotAbsent
	}
	if !u.IsActive {
		return errUserActive
	}
	d, err := s.Parse()
	if err != nil {
		return err
	}
	key, roleID := "", int64(0)
	if len(d.Roles) > 0 {
		key, roleID = d.Roles[0].RoleKey, d.Roles[0].RoleID
	} else if len(d.Collaborations) > 0 {
		key = slithub_role_model.ModeKeys[perm.AccessMode(d.Collaborations[0].Mode)]
	}
	if key == "" && roleID == 0 {
		return errSnapshotAbsent
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_role.SetCollaboratorRole(ctx, doer, repo, u, key, roleID); err != nil {
			return err
		}
		if err := rewatch(ctx, u, d.Watches); err != nil {
			return err
		}
		if err := slithub_outside_model.DeleteSnapshot(ctx, s.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionCollaboratorReinstate, audit.ScopeFromRepository(repo),
			map[string]any{"user_id": u.ID}, map[string]any{"user_id": u.ID, "snapshot": d})
	})
}

// toFormer converts snapshots for the API and the pages; private repository names the doer cannot read are masked.
func toFormer(ctx context.Context, doer *user_model.User, rows []*slithub_outside_model.Snapshot) []*api.SlithubFormerAccess {
	out := make([]*api.SlithubFormerAccess, 0, len(rows))
	for _, s := range rows {
		u, err := user_model.GetUserByID(ctx, s.UserID)
		if err != nil {
			continue
		}
		d, err := s.Parse()
		if err != nil {
			continue
		}
		f := &api.SlithubFormerAccess{User: convert.ToUser(ctx, u, doer), Kind: s.Kind, Reason: s.Reason, Teams: []string{}, Repositories: []string{},
			Created: time.Unix(s.CreatedUnix, 0).UTC()}
		for _, id := range d.Teams {
			if t, err := organization.GetTeamByID(ctx, id); err == nil {
				f.Teams = append(f.Teams, t.Name)
			}
		}
		for _, c := range d.Collaborations {
			if r, err := repo_model.GetRepositoryByID(ctx, c.RepoID); err == nil {
				name := r.FullName()
				if r.IsPrivate && !doer.IsAdmin {
					if ok, _ := repo_model.IsCollaborator(ctx, r.ID, doer.ID); !ok && r.OwnerID != doer.ID {
						if own, _ := organization.IsOrganizationOwner(ctx, r.OwnerID, doer.ID); !own {
							name = ""
						}
					}
				}
				f.Repositories = append(f.Repositories, name)
			}
		}
		out = append(out, f)
	}
	return out
}

// ListFormerCollaborators lists the collaborator snapshots of repo for doers who may reinstate (4.7).
func ListFormerCollaborators(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opts db.ListOptions) ([]*api.SlithubFormerAccess, int64, error) {
	if !slithub_role.CanAssign(ctx, doer, slithub_role.RepoScope(repo)) {
		return nil, 0, errListFormer
	}
	rows, n, err := slithub_outside_model.ListSnapshots(ctx, slithub_outside_model.KindCollaborator, 0, repo.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	return toFormer(ctx, doer, rows), n, nil
}

// ListFormerMembers lists the member snapshots of the organisation (owners).
func ListFormerMembers(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*api.SlithubFormerAccess, int64, error) {
	if err := mayOwn(ctx, doer, org.ID); err != nil {
		return nil, 0, err
	}
	rows, n, err := slithub_outside_model.ListSnapshots(ctx, slithub_outside_model.KindMember, org.ID, 0, opts)
	if err != nil {
		return nil, 0, err
	}
	return toFormer(ctx, doer, rows), n, nil
}

// ListOutsideCollaborators lists the non-members with collaborations on the organisation's repositories (owners).
func ListOutsideCollaborators(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*api.SlithubOutsideCollaborator, int64, error) {
	if err := mayOwn(ctx, doer, org.ID); err != nil {
		return nil, 0, err
	}
	cs := make([]*repo_model.Collaboration, 0)
	if err := db.GetEngine(ctx).Where(builder.In("repo_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": org.ID})).
		And(builder.NotIn("user_id", builder.Select("uid").From("org_user").Where(builder.Eq{"org_id": org.ID})))).
		OrderBy("user_id, repo_id").Find(&cs); err != nil {
		return nil, 0, err
	}
	// shortcut: grouped and paged in memory; a GROUP BY query is the upgrade for organisations with many collaborators.
	out := make([]*api.SlithubOutsideCollaborator, 0)
	var cur *api.SlithubOutsideCollaborator
	var curID int64
	for _, c := range cs {
		if cur == nil || c.UserID != curID {
			u, err := user_model.GetUserByID(ctx, c.UserID)
			if err != nil {
				continue
			}
			cur, curID = &api.SlithubOutsideCollaborator{User: convert.ToUser(ctx, u, doer), Repositories: []string{}}, c.UserID
			out = append(out, cur)
		}
		if r, err := repo_model.GetRepositoryByID(ctx, c.RepoID); err == nil {
			cur.Repositories = append(cur.Repositories, r.Name)
		}
	}
	total := len(out)
	if opts.PageSize > 0 {
		skip, take := opts.GetSkipTake()
		out = out[min(skip, total):min(skip+take, total)]
	}
	return out, int64(total), nil
}
