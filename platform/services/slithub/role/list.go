// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

var errListAssignments = refuse(util.ErrPermissionDenied, "role", "list_assignments", "you may not list role assignments here")

// Sources of a listed assignment.
const (
	SourceAssignment    = "assignment"
	SourceCollaboration = "collaboration"
)

func scopeTargets(s Scope) builder.Cond {
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		return builder.Or(builder.Eq{"target_type": slithub_role_model.ScopeOrg, "target_id": s.ID},
			builder.Eq{"target_type": slithub_role_model.ScopeRepo}.And(builder.In("target_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": s.ID}))))
	case slithub_role_model.ScopeRepo:
		return builder.Eq{"target_type": slithub_role_model.ScopeRepo, "target_id": s.ID}
	}
	return builder.NewCond()
}

// lister holds the per-request lookups of one list.
type lister struct {
	ctx   context.Context
	doer  *user_model.User
	full  bool
	repos map[int64]*repo_model.Repository
}

func (l *lister) repo(id int64) *repo_model.Repository {
	if r, ok := l.repos[id]; ok {
		return r
	}
	r, err := repo_model.GetRepositoryByID(l.ctx, id)
	if err != nil {
		r = nil
	}
	l.repos[id] = r
	return r
}

// target names the target, masked for a reader who cannot read a private repository (lesson 8, A-138).
func (l *lister) target(out *api.SlithubRoleAssignment) {
	if out.TargetType == slithub_role_model.ScopeOrg {
		if o, err := user_model.GetUserByID(l.ctx, out.TargetID); err == nil {
			out.Target = o.Name
		}
		return
	}
	r := l.repo(out.TargetID)
	if r == nil {
		return
	}
	if !l.full {
		p, err := access_model.GetDoerRepoPermission(l.ctx, r, l.doer)
		if err != nil || !p.HasAnyUnitAccess() {
			out.TargetPrivate = true
			return
		}
	}
	out.Target = r.FullName()
}

func (l *lister) principal(a *slithub_role_model.Assignment, out *api.SlithubRoleAssignment) {
	switch a.PrincipalType {
	case slithub_role_model.PrincipalUser:
		if u, err := user_model.GetUserByID(l.ctx, a.PrincipalID); err == nil {
			out.Principal = u.Name
		}
	case slithub_role_model.PrincipalTeam:
		if t, err := organization.GetTeamByID(l.ctx, a.PrincipalID); err == nil {
			out.Principal = t.Name
		}
	case slithub_role_model.PrincipalGroup:
		if g, err := user_model.GetUserByID(l.ctx, a.PrincipalID); err == nil && organization.HasOrgOrUserVisible(l.ctx, g, l.doer) {
			out.Principal = g.Name
		}
		out.Active = l.groupActive(a)
	case slithub_role_model.PrincipalDirGroup:
		if g, err := slithub_role_model.GetDirGroup(l.ctx, a.PrincipalID); err == nil && g != nil {
			name := ""
			if src, err := getSourceName(l.ctx, g.SourceID); err == nil {
				name = src
			}
			out.Principal = name + ":" + g.Name
		}
	}
}

func getSourceName(ctx context.Context, id int64) (string, error) {
	var name string
	_, err := db.GetEngine(ctx).Table("login_source").Where(builder.Eq{"id": id}).Cols("name").Get(&name)
	return name, err
}

// groupActive reports whether the share of the group row's target is unexpired and not newer than the row.
func (l *lister) groupActive(a *slithub_role_model.Assignment) bool {
	s := Scope{Kind: a.TargetType, ID: a.TargetID}
	sh, err := shareOf(l.ctx, s, a.PrincipalID)
	return err == nil && sh != nil && int64(a.CreatedUnix) >= sh.CreatedUnix
}

// ListRoleAssignments lists every assignment of a role at the scope (contract S32 4.1, 016 #1): the role rows of
// all four principal kinds and, for reporter, developer and owner, the upstream collaborations of that mode.
func ListRoleAssignments(ctx context.Context, doer *user_model.User, s Scope, ref RoleRef, opts db.ListOptions) ([]*api.SlithubRoleAssignment, int64, error) {
	full, g, err := authority(ctx, doer, s)
	if err != nil {
		return nil, 0, err
	}
	if !full && !g.Has(slithub_role_model.PermAssignRoles) && !g.Has(slithub_role_model.PermManageRoles) {
		return nil, 0, errListAssignments
	}
	row, err := rowAt(ctx, s, ref)
	if err != nil {
		return nil, 0, err
	}
	// shortcut: rows and collaborations are joined and paged in memory; a UNION query is the upgrade for huge roles.
	rows, _, err := slithub_role_model.ListRoleAssignments(ctx, ref.Key, ref.ID, scopeTargets(s), db.ListOptions{})
	if err != nil {
		return nil, 0, err
	}
	l := &lister{ctx: ctx, doer: doer, full: full, repos: map[int64]*repo_model.Repository{}}
	out := make([]*api.SlithubRoleAssignment, 0, len(rows))
	for _, a := range rows {
		created := a.CreatedUnix.AsTime().UTC()
		o := &api.SlithubRoleAssignment{
			ID: a.ID, Role: row.Label, TargetType: a.TargetType, TargetID: a.TargetID, PrincipalType: a.PrincipalType,
			PrincipalID: a.PrincipalID, Source: SourceAssignment, Active: true, Created: &created,
		}
		if row.Key != "" {
			o.Role = row.Key
		}
		l.principal(a, o)
		l.target(o)
		out = append(out, o)
	}
	if mode, ok := slithub_role_model.KeyMode(ref.Key); ok && ref.ID == 0 && s.Kind != slithub_role_model.ScopeInstance {
		cs := make([]*repo_model.Collaboration, 0)
		repos := builder.Select("id").From("repository").Where(builder.Eq{"owner_id": s.ID})
		if s.Kind == slithub_role_model.ScopeRepo {
			repos = builder.Select("id").From("repository").Where(builder.Eq{"id": s.ID})
		}
		if err := db.GetEngine(ctx).Where(builder.Eq{"mode": mode}.And(builder.In("repo_id", repos))).OrderBy("repo_id, user_id").Find(&cs); err != nil {
			return nil, 0, err
		}
		for _, c := range cs {
			created := c.CreatedUnix.AsTime().UTC()
			o := &api.SlithubRoleAssignment{
				Role: ref.Key, TargetType: slithub_role_model.ScopeRepo, TargetID: c.RepoID, PrincipalType: slithub_role_model.PrincipalUser,
				PrincipalID: c.UserID, Source: SourceCollaboration, Active: true, Created: &created,
			}
			if u, err := user_model.GetUserByID(ctx, c.UserID); err == nil {
				o.Principal = u.Name
			}
			l.target(o)
			out = append(out, o)
		}
	}
	total := len(out)
	if opts.PageSize > 0 {
		skip, take := opts.GetSkipTake()
		out = out[min(skip, total):min(skip+take, total)]
	}
	return out, int64(total), nil
}
