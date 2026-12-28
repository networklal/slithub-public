// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package outside holds the access snapshots taken before a member or a collaborator is removed, so that an owner
// can reinstate the earlier access (contract S32 section 3, BR-IAM-04-024 Rule 1).
package outside

import (
	"context"
	"encoding/json"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/erasure"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/modules/slithub/registry"

	"xorm.io/builder"
)

// Snapshot kinds and reasons.
const (
	KindMember       = "member"
	KindCollaborator = "collaborator"
	ReasonRemove     = "remove"
	ReasonConvert    = "convert"
)

// secondsPerDay converts the registry window to seconds (R9: a unit constant).
const secondsPerDay = 24 * 3600

// Snapshot is the access a user had in an organisation (member) or on a repository (collaborator) before removal.
type Snapshot struct {
	ID          int64  `xorm:"pk autoincr"`
	Kind        string `xorm:"VARCHAR(12) NOT NULL UNIQUE(k)"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(k)"`
	RepoID      int64  `xorm:"NOT NULL UNIQUE(k)"`
	UserID      int64  `xorm:"NOT NULL UNIQUE(k) INDEX"`
	Reason      string `xorm:"VARCHAR(10) NOT NULL"`
	Data        string `xorm:"TEXT NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL INDEX"`
}

func (Snapshot) TableName() string { return "slithub_access_snapshot" }

// RoleRow is one S29 user assignment of a snapshot.
type RoleRow struct {
	TargetType string `json:"target_type"`
	TargetID   int64  `json:"target_id"`
	RoleKey    string `json:"role_key"`
	RoleID     int64  `json:"role_id"`
}

// Collab is one collaboration of a snapshot.
type Collab struct {
	RepoID int64 `json:"repo_id"`
	Mode   int   `json:"mode"`
}

// Data is the stored access.
type Data struct {
	Teams          []int64   `json:"teams"`
	Roles          []RoleRow `json:"roles"`
	Collaborations []Collab  `json:"collaborations"`
	Watches        []int64   `json:"watches"`
	AddedRepoIDs   []int64   `json:"added_repo_ids"`
}

// Parse decodes the snapshot's data.
func (s *Snapshot) Parse() (*Data, error) {
	d := new(Data)
	return d, json.Unmarshal([]byte(s.Data), d)
}

func init() {
	db.RegisterModel(new(Snapshot))
	erasure.RegisterCleaner("slithub_access_snapshot", func(ctx context.Context, uid int64) (int64, error) {
		return db.GetEngine(ctx).Where(builder.Eq{"user_id": uid}).Delete(new(Snapshot))
	})
}

func cutoff() int64 {
	days := registry.Int(registry.KeyOutsideSnapshotDays, registry.Scope{Kind: registry.ScopeInstance})
	return time.Now().Unix() - days*secondsPerDay
}

// Purge deletes snapshots older than the window and snapshots whose organisation or repository is gone.
func Purge(ctx context.Context) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where(builder.Lt{"created_unix": cutoff()}).Delete(new(Snapshot)); err != nil {
		return err
	}
	if _, err := e.Where(builder.Gt{"org_id": 0}.And(builder.NotIn("org_id", builder.Select("id").From("`user`")))).Delete(new(Snapshot)); err != nil {
		return err
	}
	_, err := e.Where(builder.Gt{"repo_id": 0}.And(builder.NotIn("repo_id", builder.Select("id").From("repository")))).Delete(new(Snapshot))
	return err
}

func orgRepoIDs(orgID int64) *builder.Builder {
	return builder.Select("id").From("repository").Where(builder.Eq{"owner_id": orgID})
}

func collect(ctx context.Context, uid int64, repoCond *builder.Builder, roleCond builder.Cond, teamOrgID int64) (*Data, error) {
	e := db.GetEngine(ctx)
	d := &Data{Teams: []int64{}, Roles: []RoleRow{}, Collaborations: []Collab{}, Watches: []int64{}, AddedRepoIDs: []int64{}}
	if teamOrgID > 0 {
		if err := e.Table("team_user").Where(builder.Eq{"org_id": teamOrgID, "uid": uid}).Cols("team_id").OrderBy("team_id").Find(&d.Teams); err != nil {
			return nil, err
		}
	}
	var as []*slithub_role_model.Assignment
	if err := e.Where(builder.Eq{"principal_type": slithub_role_model.PrincipalUser, "principal_id": uid}.And(roleCond)).OrderBy("id").Find(&as); err != nil {
		return nil, err
	}
	for _, a := range as {
		d.Roles = append(d.Roles, RoleRow{TargetType: a.TargetType, TargetID: a.TargetID, RoleKey: a.RoleKey, RoleID: a.RoleID})
	}
	var cs []*repo_model.Collaboration
	if err := e.Where(builder.Eq{"user_id": uid}.And(builder.In("repo_id", repoCond))).OrderBy("repo_id").Find(&cs); err != nil {
		return nil, err
	}
	for _, c := range cs {
		d.Collaborations = append(d.Collaborations, Collab{RepoID: c.RepoID, Mode: int(c.Mode)})
	}
	if err := e.Table("watch").Where(builder.Eq{"user_id": uid}.And(builder.In("mode", repo_model.WatchModeNormal, repo_model.WatchModeAuto)).
		And(builder.In("repo_id", repoCond))).Cols("repo_id").OrderBy("repo_id").Find(&d.Watches); err != nil {
		return nil, err
	}
	return d, nil
}

func save(ctx context.Context, kind string, orgID, repoID, uid int64, d *Data) error {
	if err := Purge(ctx); err != nil {
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if _, err := db.GetEngine(ctx).Where(builder.Eq{"kind": kind, "org_id": orgID, "repo_id": repoID, "user_id": uid}).Delete(new(Snapshot)); err != nil {
		return err
	}
	return db.Insert(ctx, &Snapshot{Kind: kind, OrgID: orgID, RepoID: repoID, UserID: uid, Reason: ReasonRemove, Data: string(b), CreatedUnix: time.Now().Unix()})
}

// SnapshotMember stores the access of member uid in the organisation: teams, S29 rows on the organisation and its
// repositories, collaborations and watches on its repositories.
func SnapshotMember(ctx context.Context, orgID, uid int64) error {
	repos := orgRepoIDs(orgID)
	roleCond := builder.Or(builder.Eq{"target_type": slithub_role_model.ScopeOrg, "target_id": orgID},
		builder.Eq{"target_type": slithub_role_model.ScopeRepo}.And(builder.In("target_id", repos)))
	d, err := collect(ctx, uid, repos, roleCond, orgID)
	if err != nil {
		return err
	}
	return save(ctx, KindMember, orgID, 0, uid, d)
}

// SnapshotCollaborator stores the access of user uid on repo; it writes only when a collaboration or a repository
// role row exists.
func SnapshotCollaborator(ctx context.Context, repo *repo_model.Repository, uid int64) error {
	repos := builder.Select("id").From("repository").Where(builder.Eq{"id": repo.ID})
	d, err := collect(ctx, uid, repos, builder.Eq{"target_type": slithub_role_model.ScopeRepo, "target_id": repo.ID}, 0)
	if err != nil || (len(d.Collaborations) == 0 && len(d.Roles) == 0) {
		return err
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	var orgID int64
	if repo.Owner.IsOrganization() {
		orgID = repo.OwnerID
	}
	return save(ctx, KindCollaborator, orgID, repo.ID, uid, d)
}

// MarkConverted sets the reason convert and the repositories a conversion added on the member snapshot.
func MarkConverted(ctx context.Context, orgID, uid int64, added []int64) error {
	s, err := GetSnapshot(ctx, KindMember, orgID, 0, uid)
	if err != nil || s == nil {
		return err
	}
	d, err := s.Parse()
	if err != nil {
		return err
	}
	d.AddedRepoIDs = added
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	s.Reason, s.Data = ReasonConvert, string(b)
	_, err = db.GetEngine(ctx).ID(s.ID).Cols("reason", "data").Update(s)
	return err
}

// GetSnapshot returns the snapshot, nil when absent or older than the window.
func GetSnapshot(ctx context.Context, kind string, orgID, repoID, uid int64) (*Snapshot, error) {
	s := new(Snapshot)
	has, err := db.GetEngine(ctx).Where(builder.Eq{"kind": kind, "org_id": orgID, "repo_id": repoID, "user_id": uid}.
		And(builder.Gte{"created_unix": cutoff()})).Get(s)
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// ListSnapshots lists the snapshots of one organisation (member) or repository (collaborator), newest first.
func ListSnapshots(ctx context.Context, kind string, orgID, repoID int64, opts db.ListOptions) ([]*Snapshot, int64, error) {
	if err := Purge(ctx); err != nil {
		return nil, 0, err
	}
	cond := builder.Eq{"kind": kind}
	if kind == KindMember {
		cond["org_id"] = orgID
	} else {
		cond["repo_id"] = repoID
	}
	sess := db.GetEngine(ctx).Where(cond).OrderBy("created_unix DESC, id DESC")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	rows := make([]*Snapshot, 0)
	n, err := sess.FindAndCount(&rows)
	return rows, n, err
}

// DeleteSnapshot removes one snapshot.
func DeleteSnapshot(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Snapshot))
	return err
}
