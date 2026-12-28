// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oauthapproval stores the OAuth application decisions and approval requests of organisations (contract S42
// section 3, BR-IAM-05-015). It imports only models/db and modules, so models/auth may import it.
package oauthapproval

import (
	"context"
	"sort"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Approval))
	db.RegisterModel(new(Request))
}

// Decision states; an application without an approval row is pending.
const (
	StateApproved = "approved"
	StateDenied   = "denied"
	StatePending  = "pending"
)

// Approval is the decision of organisation OrgID on OAuth2 application AppID.
type Approval struct {
	ID          int64  `xorm:"pk autoincr"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(org_app)"`
	AppID       int64  `xorm:"NOT NULL UNIQUE(org_app) INDEX"`
	State       string `xorm:"VARCHAR(16) NOT NULL"`
	DecidedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	DecidedUnix int64  `xorm:"NOT NULL"`
}

func (Approval) TableName() string { return "slithub_oauth_app_approval" }

// Request is the approval request of member RequesterID for application AppID in organisation OrgID.
type Request struct {
	ID          int64  `xorm:"pk autoincr"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(org_app_user)"`
	AppID       int64  `xorm:"NOT NULL UNIQUE(org_app_user) INDEX"`
	RequesterID int64  `xorm:"NOT NULL UNIQUE(org_app_user) INDEX"`
	Reason      string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (Request) TableName() string { return "slithub_oauth_app_request" }

// GetApproval is the decision row of orgID on appID, or nil.
func GetApproval(ctx context.Context, orgID, appID int64) (*Approval, error) {
	a := new(Approval)
	has, err := db.GetEngine(ctx).Where("org_id = ? AND app_id = ?", orgID, appID).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// ApprovedAll reports whether every organisation of orgIDs approved appID; missing is the first one that did not.
func ApprovedAll(ctx context.Context, orgIDs []int64, appID int64) (approved bool, missing int64, err error) {
	if len(orgIDs) == 0 {
		return true, 0, nil
	}
	var ids []int64
	if err := db.GetEngine(ctx).Table("slithub_oauth_app_approval").Cols("org_id").
		Where(builder.In("org_id", orgIDs).And(builder.Eq{"app_id": appID, "state": StateApproved})).Find(&ids); err != nil {
		return false, 0, err
	}
	ok := make(map[int64]bool, len(ids))
	for _, id := range ids {
		ok[id] = true
	}
	for _, id := range orgIDs {
		if !ok[id] {
			return false, id, nil
		}
	}
	return true, 0, nil
}

// SetState stores state for appID at orgID (insert or update by the unique key).
func SetState(ctx context.Context, orgID, appID int64, state string, doerID int64) error {
	now := int64(timeutil.TimeStampNow())
	e := db.GetEngine(ctx)
	n, err := e.Where("org_id = ? AND app_id = ?", orgID, appID).Cols("state", "decided_by", "decided_unix").
		Update(&Approval{State: state, DecidedBy: doerID, DecidedUnix: now})
	if err != nil || n > 0 {
		return err
	}
	_, err = e.Insert(&Approval{OrgID: orgID, AppID: appID, State: state, DecidedBy: doerID, DecidedUnix: now})
	return err
}

// UpsertRequest files or replaces the request of userID (D2: the reason and the time are replaced).
func UpsertRequest(ctx context.Context, orgID, appID, userID int64, reason string) error {
	now := int64(timeutil.TimeStampNow())
	e := db.GetEngine(ctx)
	n, err := e.Where("org_id = ? AND app_id = ? AND requester_id = ?", orgID, appID, userID).Cols("reason", "created_unix").
		Update(&Request{Reason: reason, CreatedUnix: now})
	if err != nil || n > 0 {
		return err
	}
	_, err = e.Insert(&Request{OrgID: orgID, AppID: appID, RequesterID: userID, Reason: reason, CreatedUnix: now})
	return err
}

// OwnRequestAppIDs lists the applications for which userID has an open request at orgID (BR-IAM-05-015 H-01).
func OwnRequestAppIDs(ctx context.Context, orgID, userID int64) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).Table("slithub_oauth_app_request").Cols("app_id").
		Where("org_id = ? AND requester_id = ?", orgID, userID).Find(&ids)
}

// DeleteRequests removes the requests for appID at orgID (D1) and returns their number.
func DeleteRequests(ctx context.Context, orgID, appID int64) (int64, error) {
	return db.GetEngine(ctx).Where("org_id = ? AND app_id = ?", orgID, appID).Delete(new(Request))
}

// QueueRow is one application of the queue of an organisation: its name, owner, the number of members with a grant,
// the state and the requests (Reading R6; members appear only on their own requests).
type QueueRow struct {
	AppID    int64
	AppUID   int64
	AppName  string
	Members  int64
	State    string
	Requests []*Request
}

type appRow struct {
	ID   int64
	UID  int64
	Name string
}

// Queue lists every application with a decision row, a request row or a member grant of orgID, by name then ID.
// shortcut: three queries merged in memory (D5); one SQL union when an organisation has thousands of applications.
func Queue(ctx context.Context, orgID int64) ([]*QueueRow, error) {
	e := db.GetEngine(ctx)
	rows := map[int64]*QueueRow{}
	get := func(appID int64) *QueueRow {
		r := rows[appID]
		if r == nil {
			r = &QueueRow{AppID: appID, State: StatePending}
			rows[appID] = r
		}
		return r
	}
	var counts []struct {
		ApplicationID int64
		Members       int64
	}
	if err := e.Table("oauth2_grant").Select("oauth2_grant.application_id AS application_id, COUNT(DISTINCT oauth2_grant.user_id) AS members").
		Join("INNER", "org_user", "org_user.uid = oauth2_grant.user_id AND org_user.org_id = ?", orgID).
		GroupBy("oauth2_grant.application_id").Find(&counts); err != nil {
		return nil, err
	}
	for _, c := range counts {
		get(c.ApplicationID).Members = c.Members
	}
	var approvals []*Approval
	if err := e.Where("org_id = ?", orgID).Find(&approvals); err != nil {
		return nil, err
	}
	for _, a := range approvals {
		get(a.AppID).State = a.State
	}
	var reqs []*Request
	if err := e.Where("org_id = ?", orgID).OrderBy("created_unix, id").Find(&reqs); err != nil {
		return nil, err
	}
	for _, r := range reqs {
		q := get(r.AppID)
		q.Requests = append(q.Requests, r)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	var apps []*appRow
	if err := e.Table("oauth2_application").Cols("id", "uid", "name").In("id", ids).Find(&apps); err != nil {
		return nil, err
	}
	out := make([]*QueueRow, 0, len(apps))
	for _, a := range apps { // a row of a deleted application is left out
		r := rows[a.ID]
		r.AppUID, r.AppName = a.UID, a.Name
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AppName != out[j].AppName {
			return out[i].AppName < out[j].AppName
		}
		return out[i].AppID < out[j].AppID
	})
	return out, nil
}

// DeleteByApp removes every row of application appID (the application is deleted).
func DeleteByApp(ctx context.Context, appID int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("app_id = ?", appID).Delete(new(Approval)); err != nil {
		return err
	}
	_, err := e.Where("app_id = ?", appID).Delete(new(Request))
	return err
}

// DeleteByOrg removes every row of organisation orgID (group purge, D7).
func DeleteByOrg(ctx context.Context, orgID int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("org_id = ?", orgID).Delete(new(Approval)); err != nil {
		return err
	}
	_, err := e.Where("org_id = ?", orgID).Delete(new(Request))
	return err
}

// DeleteUserRows removes the request rows of userID (erasure cleaner).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("requester_id = ?", userID).Delete(new(Request))
}
