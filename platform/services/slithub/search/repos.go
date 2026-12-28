// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/refsearch"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	slithub_issuequery "gitea.dev/services/slithub/issuequery"

	"xorm.io/builder"
)

// repoQuery holds the parts of a repository search text (SA-15, SA-16).
type repoQuery struct {
	phrase                             string
	fields, languages, topics, license []string
}

func parseRepoQuery(keyword string) (q repoQuery, active bool) {
	var words []string
	for _, w := range strings.Fields(keyword) {
		key, value, ok := strings.Cut(w, ":")
		key, value = strings.ToLower(key), strings.ToLower(value)
		switch {
		case ok && value != "" && key == "in":
			for _, f := range strings.Split(value, ",") {
				if (f == "name" || f == "description" || f == "topics" || f == "readme") && !slices.Contains(q.fields, f) {
					q.fields = append(q.fields, f)
				}
			}
		case ok && value != "" && key == "language":
			q.languages = append(q.languages, value)
		case ok && value != "" && key == "topic":
			q.topics = append(q.topics, value)
		case ok && value != "" && key == "license":
			q.license = append(q.license, value)
		default:
			words = append(words, w)
			continue
		}
		active = true
	}
	q.phrase = strings.Join(words, " ")
	if len(q.fields) == 0 {
		q.fields = []string{"name", "description", "topics"}
	}
	return q, active
}

func repoIDsIn(table, where string, cond builder.Cond) builder.Cond {
	return builder.In("`repository`.id", builder.Select(table+".repo_id").From(table).Where(cond))
}

// ReadmeOptions narrow the README part of a repository search.
type ReadmeOptions struct {
	Hide func(ownerID int64) bool // owners the request may not see (SA-39); nil when the caller's set already has none
	Off  bool                     // the second factor is overdue
}

// readmeCond matches README words. README text is code: it needs the code unit, for every doer (A-414 6).
func readmeCond(ctx context.Context, doer *user_model.User, words string, opts ReadmeOptions) (builder.Cond, error) {
	if opts.Off || unit.TypeCode.UnitGlobalDisabled() {
		return never(), nil
	}
	cond := slithub_repoindex_model.ReadmeCond(words).
		And(builder.In("`repository`.id", builder.Select("id").From("repository").Where(repo_model.AccessibleRepositoryCondition(doer, unit.TypeCode)))).
		And(builder.In("`repository`.id", builder.Select("repo_id").From("repo_unit").Where(builder.Eq{"type": unit.TypeCode})))
	if opts.Hide == nil {
		return cond, nil
	}
	var owners []int64
	if err := db.GetEngine(ctx).Table("repository").Where(cond).Distinct("owner_id").Find(&owners); err != nil {
		return nil, err
	}
	if owners = slices.DeleteFunc(owners, opts.Hide); len(owners) == 0 {
		return never(), nil
	}
	return cond.And(builder.In("`repository`.owner_id", owners)), nil
}

// RepoQuery is the whole match of a repository search text; active tells whether it holds a qualifier.
func RepoQuery(ctx context.Context, doer *user_model.User, keyword string, opts ReadmeOptions) (cond builder.Cond, active bool, err error) {
	q, active := parseRepoQuery(keyword)
	cond = builder.NewCond()
	if q.phrase != "" {
		match := builder.NewCond()
		for _, f := range q.fields {
			switch f {
			case "name":
				match = match.Or(refsearch.Contains("`repository`.lower_name", q.phrase))
			case "description":
				match = match.Or(refsearch.Contains("`repository`.description", q.phrase))
			case "topics":
				match = match.Or(builder.In("`repository`.id", builder.Select("repo_topic.repo_id").From("repo_topic").
					Join("INNER", "topic", "topic.id = repo_topic.topic_id").Where(refsearch.Contains("topic.name", q.phrase))))
			case "readme":
				readme, err := readmeCond(ctx, doer, q.phrase, opts)
				if err != nil {
					return nil, false, err
				}
				match = match.Or(readme)
			}
		}
		if !match.IsValid() {
			match = never()
		}
		cond = cond.And(match)
	}
	if len(q.languages) > 0 {
		cond = cond.And(repoIDsIn("language_stat", "", builder.And(builder.Eq{"language_stat.is_primary": true},
			builder.In("LOWER(language_stat.language)", q.languages))))
	}
	if len(q.topics) > 0 {
		cond = cond.And(builder.In("`repository`.id", builder.Select("repo_topic.repo_id").From("repo_topic").
			Join("INNER", "topic", "topic.id = repo_topic.topic_id").Where(builder.In("topic.name", q.topics))))
	}
	if len(q.license) > 0 {
		cond = cond.And(repoIDsIn("repo_license", "", builder.In("LOWER(repo_license.license)", q.license)))
	}
	return cond, active, nil
}

// repoSortKeys are the orderings of the repository results; each is a key of repo_model.OrderByFlatMap.
func repoSortKeys() []string {
	keys := []string{"newest", "oldest", "recentupdate", "leastupdate"}
	if !setting.Repository.DisableStars {
		keys = append(keys, "moststars", "feweststars")
	}
	return append(keys, "mostforks", "fewestforks")
}

func repositories(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	text, key, _ := slithub_issuequery.RepoSort(r.Text) // a sort: token is never part of the phrase (BR-SEARCH-01-020)
	out.sorts = repoSortKeys()
	if !slices.Contains(out.sorts, key) {
		if key = r.Sort; !slices.Contains(out.sorts, key) {
			if key = setting.UI.ExploreDefaultSort; repo_model.OrderByFlatMap[key] == "" {
				key = "recentupdate"
			}
		}
	}
	out.sort = key
	match, _, err := RepoQuery(ctx, r.Doer, text, ReadmeOptions{})
	if err != nil {
		return out, err
	}
	cond := RepoCond(r.Scope, r.Doer, 0).And(match)

	var langs []Language
	if err := db.GetEngine(ctx).Table("language_stat").Select("language AS name, COUNT(*) AS count").
		Where(builder.And(builder.Eq{"is_primary": true}, builder.In("repo_id", builder.Select("id").From("repository").Where(cond)))).
		GroupBy("language").Find(&langs); err != nil {
		return out, err
	}
	out.languages = topLanguages(langs)
	if r.Language != "" {
		cond = cond.And(repoIDsIn("language_stat", "", builder.Eq{"language_stat.is_primary": true, "language_stat.language": r.Language}))
	}

	if out.total, err = db.GetEngine(ctx).Where(cond).Count(new(repo_model.Repository)); err != nil {
		return out, err
	}
	var repos repo_model.RepositoryList
	if err := db.GetEngine(ctx).Where(cond).OrderBy(repo_model.OrderByFlatMap[key].String()+", `repository`.id").
		Limit(pageSize(), (page-1)*pageSize()).Find(&repos); err != nil {
		return out, err
	}
	for _, repo := range repos {
		out.items = append(out.items, Item{Title: repo.OwnerName + "/" + repo.Name, URL: repo.Link(), Meta: snippet(repo.Description)})
	}
	return out, nil
}

func topLanguages(langs []Language) []Language {
	slices.SortFunc(langs, func(a, b Language) int {
		if a.Count != b.Count {
			return int(b.Count - a.Count)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return langs[:min(len(langs), maxLanguages)]
}
