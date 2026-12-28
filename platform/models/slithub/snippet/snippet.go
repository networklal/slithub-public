// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package snippet stores personal snippets: a row per snippet beside its own bare Git repository under
// <RepoRootPath>/-snippets/<id>.git (contract W18-COLLAB03b D1, D2, BR-COLLAB-03-021, BR-COLLAB-03-023).
package snippet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"

	"gitea.dev/models/db"
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Snippet))
}

// Visibility levels (D2). There is no public level (BR-COLLAB-03-021 Rule 4).
const (
	Private  = "private"
	Unlisted = "unlisted"
	Internal = "internal"
)

// Levels are the visibility levels in display order.
var Levels = []string{Private, Unlisted, Internal}

const (
	// Dir is the directory of the snippet repositories under RepoRootPath; no user name starts with "-".
	Dir = "-snippets"
	// Branch is the single branch of a snippet repository.
	Branch = "main"
)

// Snippet is one personal snippet (D2). WasListed is set once the level has been internal and never cleared (RS-30).
type Snippet struct {
	ID          int64              `xorm:"pk autoincr"`
	Slug        string             `xorm:"CHAR(32) UNIQUE NOT NULL"`
	OwnerID     int64              `xorm:"INDEX NOT NULL"`
	Title       string             `xorm:"VARCHAR(255) NOT NULL"`
	Description string             `xorm:"TEXT"`
	Visibility  string             `xorm:"VARCHAR(16) NOT NULL"`
	WasListed   bool               `xorm:"NOT NULL DEFAULT false"`
	ForkID      int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix timeutil.TimeStamp `xorm:"updated"`
}

func (Snippet) TableName() string { return "slithub_snippet" }

var slugRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidSlug reports whether s has the shape of a snippet slug.
func ValidSlug(s string) bool { return slugRe.MatchString(s) }

// Insert gives s an unguessable 128-bit slug (RS-3) and inserts it.
func Insert(ctx context.Context, s *Snippet) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	s.Slug = hex.EncodeToString(b)
	return db.Insert(ctx, s)
}

// GetBySlug returns the snippet, or an error that is util.ErrNotExist.
func GetBySlug(ctx context.Context, slug string) (*Snippet, error) {
	if !ValidSlug(slug) {
		return nil, util.ErrNotExist
	}
	s := new(Snippet)
	has, err := db.GetEngine(ctx).Where("slug = ?", slug).Get(s)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, util.ErrNotExist
	}
	return s, nil
}

// GetByID returns the snippet, or an error that is util.ErrNotExist.
func GetByID(ctx context.Context, id int64) (*Snippet, error) {
	s := new(Snippet)
	has, err := db.GetEngine(ctx).ID(id).Get(s)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, util.ErrNotExist
	}
	return s, nil
}

// eligible: an authenticated employee who may read the unlisted and internal snippets of others (D3).
func eligible(viewer *user_model.User) bool {
	return viewer != nil && viewer.IsActive && !viewer.ProhibitLogin && !viewer.IsRestricted && viewer.IsIndividual()
}

// CanRead is the one read rule of snippets (D3): the owner reads all their snippets; an eligible viewer reads the
// unlisted and internal snippets of an owner whose profile is not private; nobody else reads anything.
func CanRead(_ context.Context, s *Snippet, owner, viewer *user_model.User) bool {
	if viewer == nil {
		return false
	}
	if viewer.ID == s.OwnerID {
		return true
	}
	if s.Visibility != Unlisted && s.Visibility != Internal {
		return false
	}
	return eligible(viewer) && owner != nil && owner.ID == s.OwnerID && owner.Visibility != structs.VisibleTypePrivate
}

// ListDiscoverable returns the internal snippets CanRead admits for viewer, newest first (D4, RS-34).
func ListDiscoverable(ctx context.Context, viewer *user_model.User, page, pageSize int) ([]*Snippet, int64, error) {
	if viewer == nil {
		return nil, 0, nil
	}
	who := builder.Cond(builder.Eq{"owner_id": viewer.ID})
	if eligible(viewer) {
		who = builder.Or(who, builder.In("owner_id", builder.Select("id").From("`user`").
			Where(builder.Neq{"visibility": structs.VisibleTypePrivate})))
	}
	var list []*Snippet
	total, err := db.GetEngine(ctx).Where(builder.And(builder.Eq{"visibility": Internal}, who)).
		Desc("created_unix", "id").Omit("description").Limit(pageSize, (max(page, 1)-1)*pageSize).FindAndCount(&list)
	return list, total, err
}

// UpdateVisibility writes s.Visibility and s.WasListed when the stored level and mark are still those read; false
// means the row changed meanwhile.
func UpdateVisibility(ctx context.Context, s *Snippet, before string, beforeListed bool) (bool, error) {
	n, err := db.GetEngine(ctx).ID(s.ID).Where("visibility = ? AND was_listed = ?", before, beforeListed).Cols("visibility", "was_listed", "updated_unix").Update(s)
	return n == 1, err
}

// DeleteByOwner deletes the owner's rows and returns their IDs; RemoveRepos removes the repositories after commit.
func DeleteByOwner(ctx context.Context, ownerID int64) ([]int64, error) {
	var ids []int64
	if err := db.GetEngine(ctx).Table("slithub_snippet").Where("owner_id = ?", ownerID).Cols("id").Find(&ids); err != nil {
		return nil, err
	}
	if err := DeleteFindings(ctx, ownerID); err != nil {
		return nil, err
	}
	_, err := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Delete(new(Snippet))
	return ids, err
}

// RemoveRepos removes the repositories of deleted snippets; a failure becomes a system notice.
func RemoveRepos(ctx context.Context, ids []int64) {
	for _, id := range ids {
		path := gitrepo.RepoLocalPath(StorageRepo(id))
		if err := util.RemoveAllWithRetry(path); err != nil {
			log.Error("slithub snippet: remove %s: %v", path, err)
			_ = system_model.CreateNotice(ctx, system_model.NoticeTask, fmt.Sprintf("delete snippet %d: %v", id, err))
		}
	}
}

// StorageRepo is the Git repository of snippet id (D1).
func StorageRepo(id int64) gitrepo.RepositoryFacade {
	return gitrepo.RepositoryManaged(fmt.Sprintf("slithub-snippet-%d", id), fmt.Sprintf("%s/%d.git", Dir, id))
}

// URLPath is the web path of a snippet.
func (s *Snippet) URLPath() string { return setting.AppSubURL + "/-/snippets/" + s.Slug }
