// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package placeholder attributes imported activity to placeholder accounts and reassigns it with the target's consent
// (contract W18-MIG04a, BR-MIG-04-001, -007, -009). It imports no services/migrations, services/org or
// services/repository package.
package placeholder

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

const (
	maxSourceHost = 512 // width of slithub_placeholder.source_host
	maxName       = 255 // width of source_username and source_display_name
)

// Member is one membership of the source repository.
type Member struct {
	SourceID   int64
	Username   string
	Permission string // read, write, admin or owner
}

// Mapper maps source users of one import to Platform users (D3). It is used by one import at a time.
type Mapper struct {
	topOrgID   int64
	sourceHost string
	importType string
	lookup     func(ctx context.Context, username string) (string, error)
	cache      map[int64]int64
	handedOut  map[int64]bool    // placeholder account IDs this import attributed rows to
	preCreate  func(name string) // tests: between the login check and the insert
}

// TopOrgID is the root of the group tree that holds orgID (RM-3).
func TopOrgID(orgID int64) int64 {
	if up := grouptree.Ancestors(orgID); len(up) > 0 {
		return up[len(up)-1]
	}
	return orgID
}

// NewMapper builds the mapper of one import into owner; nil for an owner that is not an organisation (RM-3). lookup
// returns the display name of a source user and may be nil.
func NewMapper(_ context.Context, owner *user_model.User, sourceHost, importType string, lookup func(ctx context.Context, username string) (string, error)) (*Mapper, error) {
	if owner == nil || !owner.IsOrganization() {
		return nil, nil
	}
	if len(sourceHost) > maxSourceHost {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "the source address is too long")
	}
	return &Mapper{
		topOrgID: TopOrgID(owner.ID), sourceHost: sourceHost, importType: importType, lookup: lookup,
		cache: map[int64]int64{}, handedOut: map[int64]bool{},
	}, nil
}

// UserID is the Platform user that gets the activity of a source user: the target of a completed reassignment,
// otherwise the placeholder account. 0 (a user deleted on the source) keeps the base behaviour.
func (m *Mapper) UserID(ctx context.Context, srcID int64, srcName string) (int64, error) {
	if srcID <= 0 {
		return 0, nil
	}
	if id, ok := m.cache[srcID]; ok {
		return id, nil
	}
	row, err := m.ensure(ctx, srcID, srcName)
	if err != nil {
		return 0, err
	}
	target, err := completedTarget(ctx, row)
	if err != nil {
		return 0, err
	}
	id := row.UserID
	if target > 0 {
		id = target
	} else {
		m.handedOut[row.UserID] = true
	}
	m.cache[srcID] = id
	return id, nil
}

// completedTarget is the still valid target of the completed reassignment of row, or 0.
func completedTarget(ctx context.Context, row *slithub_placeholder_model.Placeholder) (int64, error) {
	r := &slithub_placeholder_model.Reassignment{}
	has, err := db.GetEngine(ctx).Where("placeholder_id = ? AND state = ?", row.ID, slithub_placeholder_model.StateCompleted).Get(r)
	if err != nil || !has {
		return 0, err
	}
	target, err := user_model.GetUserByID(ctx, r.TargetID)
	if user_model.IsErrUserNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	reason, err := invalidTarget(ctx, target, row.TopOrgID)
	if err != nil || reason != "" {
		return 0, err
	}
	return target.ID, nil
}

// invalidTarget names why u cannot take a placeholder of topOrgID, or "" (RM-11), without the visibility check.
func invalidTarget(ctx context.Context, u *user_model.User, topOrgID int64) (string, error) {
	switch {
	case u.IsOrganization():
		return "is an organisation", nil
	case slithub_placeholder_model.IsAccount(u):
		return "is a placeholder", nil
	case u.IsTypeBot():
		own, err := isOrgServiceAccount(ctx, u.ID, topOrgID)
		if err != nil {
			return "", err
		}
		if !own {
			return "is a bot outside this organisation", nil
		}
	case u.Type != user_model.UserTypeIndividual:
		return "no such user", nil
	}
	if !u.IsActive || u.ProhibitLogin {
		return "cannot sign in", nil
	}
	return "", nil
}

func isOrgServiceAccount(ctx context.Context, userID, orgID int64) (bool, error) {
	row, err := serviceaccount.Get(ctx, userID)
	if err != nil || row == nil {
		return false, err
	}
	return row.Level == serviceaccount.LevelOrg && row.OrgID == orgID, nil
}

func (m *Mapper) find(ctx context.Context, srcID int64) (*slithub_placeholder_model.Placeholder, error) {
	row := &slithub_placeholder_model.Placeholder{}
	has, err := db.GetEngine(ctx).Where("top_org_id = ? AND source_host = ? AND source_user_id = ?", m.topOrgID, m.sourceHost, srcID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// ensure returns the placeholder of a source user, creating its account when missing or deleted. Two imports may
// race here: each try is one transaction, and a failed try reads the row again outside it.
func (m *Mapper) ensure(ctx context.Context, srcID int64, srcName string) (*slithub_placeholder_model.Placeholder, error) {
	row, err := m.find(ctx, srcID)
	if err != nil {
		return nil, err
	}
	if row != nil {
		if _, err := user_model.GetUserByID(ctx, row.UserID); !user_model.IsErrUserNotExist(err) {
			return row, err
		}
	}
	display := ""
	if m.lookup != nil {
		if display, err = m.lookup(ctx, srcName); err != nil {
			log.Warn("Placeholder display name lookup failed, the username is used: %T", err) // no address in the log
			display = ""
		}
	}
	if display == "" {
		display = srcName
	}
	display = util.TruncateRunes(display, maxName)

	stem := baseLogin(srcName)
	for n := 1; n <= loginTries; n++ {
		name := login(stem, n)
		if taken, err := loginTaken(ctx, name); err != nil {
			return nil, err
		} else if taken {
			continue
		}
		if m.preCreate != nil {
			m.preCreate(name)
		}
		created, createErr := m.create(ctx, row, name, display, srcID, srcName)
		if createErr == nil {
			return created, nil
		}
		again, err := m.find(ctx, srcID)
		if err != nil {
			return nil, err
		}
		if again != nil && (row == nil || again.UserID != row.UserID) {
			return again, nil
		}
		if taken, err := loginTaken(ctx, name); err != nil {
			return nil, err
		} else if !taken {
			return nil, createErr
		}
	}
	return nil, errors.New("no free placeholder login")
}

func loginTaken(ctx context.Context, name string) (bool, error) {
	if user_model.IsUsableUsername(name) != nil {
		return true, nil
	}
	if taken, err := user_model.IsUserExist(ctx, 0, name); err != nil || taken {
		return taken, err
	}
	// createUser also refuses a used no-reply address, which any account may hold
	return user_model.IsEmailUsed(ctx, strings.ToLower(name)+"@"+setting.Service.NoReplyAddress)
}

func placeholderVisibility() structs.VisibleType {
	for _, v := range []structs.VisibleType{structs.VisibleTypePrivate, structs.VisibleTypeLimited} {
		if setting.Service.AllowedUserVisibilityModesSlice.IsAllowedVisibility(v) {
			return v
		}
	}
	return structs.VisibleTypePublic
}

// create makes the account and its row in one transaction; old is the row of a deleted account, or nil.
func (m *Mapper) create(ctx context.Context, old *slithub_placeholder_model.Placeholder, name, display string, srcID int64, srcName string) (*slithub_placeholder_model.Placeholder, error) {
	row := &slithub_placeholder_model.Placeholder{
		TopOrgID: m.topOrgID, SourceHost: m.sourceHost, SourceUserID: srcID, SourceUsername: util.TruncateRunes(srcName, maxName),
		SourceDisplayName: display, ImportType: m.importType, CreatedUnix: timeutil.TimeStampNow(),
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		u := &user_model.User{
			Name: name, FullName: display, Email: fmt.Sprintf("%s@%s", strings.ToLower(name), setting.Service.NoReplyAddress),
			Type: user_model.UserTypeRemoteUser, ProhibitLogin: true,
		}
		visibility, notify, noRepos := placeholderVisibility(), user_model.EmailNotificationsDisabled, 0
		if err := user_model.AdminCreateUser(ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{
			IsActive: optional.Some(true), KeepEmailPrivate: optional.Some(true), EmailNotificationsPreference: &notify,
			Visibility: &visibility, AllowCreateOrganization: optional.Some(false), MaxRepoCreation: &noRepos,
			IsRestricted: optional.Some(false),
		}); err != nil {
			return err
		}
		row.UserID = u.ID
		if old == nil {
			return db.Insert(ctx, row)
		}
		row.ID, row.CreatedUnix = old.ID, old.CreatedUnix
		_, err := db.GetEngine(ctx).ID(old.ID).Cols("user_id", "source_username", "source_display_name", "import_type").Update(row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return row, nil
}

// RecordMembers keeps one membership record per foreign member of the source repository; it grants nothing (RM-4).
func (m *Mapper) RecordMembers(ctx context.Context, repoID int64, members []Member) error {
	for _, member := range members {
		if member.SourceID <= 0 {
			continue
		}
		mode := perm_model.ParseAccessMode(member.Permission)
		if member.Permission == "owner" {
			mode = perm_model.AccessModeAdmin
		}
		if mode == perm_model.AccessModeNone {
			continue
		}
		row, err := m.ensure(ctx, member.SourceID, member.Username)
		if err != nil {
			return err
		}
		rec := &slithub_placeholder_model.Membership{PlaceholderID: row.ID, RepoID: repoID, AccessMode: int(mode), CreatedUnix: timeutil.TimeStampNow()}
		has, err := db.GetEngine(ctx).Where("placeholder_id = ? AND repo_id = ?", row.ID, repoID).Exist(new(slithub_placeholder_model.Membership))
		if err != nil {
			return err
		}
		if has { // a retried import runs in the same repository
			if _, err := db.GetEngine(ctx).Where("placeholder_id = ? AND repo_id = ?", row.ID, repoID).Cols("access_mode").Update(rec); err != nil {
				return err
			}
		} else if err := db.Insert(ctx, rec); err != nil {
			return err
		}
	}
	return nil
}

// Finish moves the rows that this import stored for a placeholder whose request was accepted while it ran.
func (m *Mapper) Finish(ctx context.Context) error {
	for userID := range m.handedOut {
		row := &slithub_placeholder_model.Placeholder{}
		has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(row)
		if err != nil {
			return err
		} else if !has {
			continue
		}
		var issueIDs []int64
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			target, err := completedTarget(ctx, row)
			if err != nil || target == 0 {
				return err
			}
			issueIDs, err = moveActivity(ctx, userID, target)
			return err
		}); err != nil {
			return err
		}
		reindex(ctx, issueIDs)
	}
	return nil
}

func reindex(ctx context.Context, issueIDs []int64) {
	for _, id := range issueIDs {
		issue_indexer.UpdateIssueIndexer(ctx, id)
	}
}

// moveActivity moves every row whose user column holds fromID to toID and returns the issues to index again (RM-22).
// It runs inside the caller's transaction.
func moveActivity(ctx context.Context, fromID, toID int64) ([]int64, error) {
	e := db.GetEngine(ctx)
	var issueIDs []int64
	if err := e.SQL("SELECT id FROM issue WHERE poster_id = ? UNION SELECT issue_id FROM review WHERE reviewer_id = ?", fromID, fromID).Find(&issueIDs); err != nil {
		return nil, err
	}
	// a reaction the target already has would break the unique key of reaction: it is dropped
	if _, err := e.Exec("DELETE FROM reaction WHERE id IN (SELECT id FROM (SELECT a.id FROM reaction a INNER JOIN reaction b ON"+
		" b.`type` = a.`type` AND b.issue_id = a.issue_id AND b.comment_id = a.comment_id AND b.original_author_id = a.original_author_id"+
		" WHERE a.user_id = ? AND b.user_id = ?) dup)", fromID, toID); err != nil {
		return nil, err
	}
	for _, query := range []string{
		"UPDATE issue SET poster_id = ? WHERE poster_id = ?",
		"UPDATE `comment` SET poster_id = ? WHERE poster_id = ?",
		"UPDATE review SET reviewer_id = ? WHERE reviewer_id = ?",
		"UPDATE reaction SET user_id = ? WHERE user_id = ?",
		"UPDATE `release` SET publisher_id = ? WHERE publisher_id = ?",
		"UPDATE issue_content_history SET poster_id = ? WHERE poster_id = ?",
	} {
		if _, err := db.GetEngine(ctx).Exec(query, toID, fromID); err != nil {
			return nil, err
		}
	}
	return issueIDs, nil
}
