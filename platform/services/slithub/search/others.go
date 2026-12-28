// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/slithub/refsearch"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"

	"xorm.io/builder"
)

func milestones(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	cond := builder.And(builder.Eq{"repo_id": r.Scope.Repo.ID}, refsearch.Contains("name", r.Text))
	var list []*issues_model.Milestone
	total, err := db.GetEngine(ctx).Where(cond).Asc("name", "id").Limit(pageSize(), (page-1)*pageSize()).FindAndCount(&list)
	if err != nil {
		return out, err
	}
	out.total = total
	for _, m := range list {
		out.items = append(out.items, Item{Title: m.Name, URL: r.Scope.Repo.Link() + "/milestone/" + strconv.FormatInt(m.ID, 10)})
	}
	return out, nil
}

// users follows the rule of the explore users page.
func users(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	order, ok := map[string]db.SearchOrderBy{"oldest": "`user`.id ASC", "alphabetically": "`user`.name ASC", "reversealphabetically": "`user`.name DESC"}[setting.UI.ExploreDefaultSort]
	if !ok {
		order = "`user`.id DESC" // newest
	}
	found, total, err := user_model.SearchUsers(ctx, user_model.SearchUserOptions{
		Actor:       r.Doer,
		Keyword:     r.Text,
		OrderBy:     order,
		Types:       []user_model.UserType{user_model.UserTypeIndividual},
		ListOptions: db.ListOptions{Page: page, PageSize: pageSize()},
		IsActive:    optional.Some(true),
		Visible:     []structs.VisibleType{structs.VisibleTypePublic, structs.VisibleTypeLimited, structs.VisibleTypePrivate},
	})
	if err != nil {
		return out, err
	}
	out.total = total
	for _, u := range found {
		out.items = append(out.items, Item{Title: u.Name, URL: u.HomeLink(), Meta: u.FullName})
	}
	return out, nil
}

// topics lists the topics a readable repository carries, with the number of those.
func topics(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	var all []Language // a name and its count
	if err := db.GetEngine(ctx).Table("repo_topic").Join("INNER", "topic", "topic.id = repo_topic.topic_id").
		Select("topic.name AS name, COUNT(*) AS count").
		Where(builder.And(refsearch.Contains("topic.name", r.Text),
			builder.In("repo_topic.repo_id", builder.Select("id").From("repository").Where(RepoCond(r.Scope, r.Doer, 0))))).
		GroupBy("topic.name").Find(&all); err != nil {
		return out, err
	}
	slices.SortFunc(all, func(a, b Language) int {
		if a.Count != b.Count {
			return int(b.Count - a.Count)
		}
		return strings.Compare(a.Name, b.Name)
	})
	out.total = int64(len(all))
	for _, t := range pageOf(all, page) {
		out.items = append(out.items, Item{
			Title: t.Name,
			URL:   setting.AppSubURL + "/-/search?" + url.Values{"search": {"topic:" + t.Name}, "type": {TypeRepositories}}.Encode(),
			Meta:  strconv.FormatInt(t.Count, 10),
		})
	}
	return out, nil
}

// packages lists the packages of the group's owners that doer may see (SA-11).
func packages(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	owners := map[int64]*user_model.User{}
	var ids []int64
	for _, id := range r.Scope.OwnerIDs {
		owner, err := user_model.GetUserByID(ctx, id)
		if user_model.IsErrUserNotExist(err) {
			continue
		} else if err != nil {
			return out, err
		}
		if organization.HasOrgOrUserVisible(ctx, owner, r.Doer) { // package pages refuse auditors
			owners[id] = owner
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	cond := builder.And(builder.In("owner_id", ids), builder.Eq{"is_internal": false}, refsearch.Contains("lower_name", r.Text),
		builder.In("id", builder.Select("package_id").From("package_version").Where(builder.Eq{"is_internal": false})))
	var list []*packages_model.Package
	total, err := db.GetEngine(ctx).Where(cond).Desc("id").Limit(pageSize(), (page-1)*pageSize()).FindAndCount(&list)
	if err != nil {
		return out, err
	}
	out.total = total
	for _, p := range list {
		owner := owners[p.OwnerID]
		out.items = append(out.items, Item{
			Title: p.Name, Meta: owner.Name + " " + string(p.Type),
			URL: setting.AppSubURL + "/" + url.PathEscape(owner.Name) + "/-/packages/" + string(p.Type) + "/" + url.PathEscape(p.LowerName),
		})
	}
	return out, nil
}
