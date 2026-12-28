// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder

import (
	"context"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/validation"
	auth_service "gitea.dev/services/auth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const host = "a.example"

type env struct {
	ctx        context.Context
	org        *organization.Organization
	owner, two *user_model.User // two: an individual who is not a member
}

func setup(t *testing.T) env {
	require.NoError(t, unittest.PrepareTestDatabase())
	return env{
		ctx:   t.Context(),
		org:   unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3}),
		owner: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}),
		two:   unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}),
	}
}

func (e env) mapper(t *testing.T) *Mapper {
	m, err := NewMapper(e.ctx, e.org.AsUser(), host, "gitea", nil)
	require.NoError(t, err)
	require.NotNil(t, m)
	return m
}

// placeholder creates the placeholder of a source user and returns its account and row.
func (e env) placeholder(t *testing.T, srcID int64, name string) (*user_model.User, *slithub_placeholder_model.Placeholder) {
	id, err := e.mapper(t).UserID(e.ctx, srcID, name)
	require.NoError(t, err)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{TopOrgID: 3, SourceUserID: srcID})
	_ = id
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: row.UserID}), row
}

func TestLogin(t *testing.T) {
	cases := map[string]string{
		"john.doe": "john.doe", "a..b__c--d": "a.b_c-d", "._x y!_.": "xy", "": "user", "éé": "user",
		"abcdefghijklmnopqrstuvwxyz": "abcdefghijklmnopqrst", "abcdefghijklmnopqrs-tuv": "abcdefghijklmnopqrs",
	}
	valid := regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	for in, want := range cases {
		assert.Equal(t, want, baseLogin(in), in)
		for _, name := range []string{login(baseLogin(in), 1), login(baseLogin(in), loginTries)} {
			assert.True(t, valid.MatchString(name), name)
			assert.True(t, validation.IsValidUsername(name), name)
			assert.LessOrEqual(t, len(name), 40, name)
		}
	}
	assert.Equal(t, "x-placeholder", login("x", 1))
	assert.Equal(t, "x-placeholder-2", login("x", 2))
}

func TestMapper(t *testing.T) {
	e := setup(t)
	full := "Ann <i>x</i>"
	m, err := NewMapper(e.ctx, e.org.AsUser(), host, "gitea", func(context.Context, string) (string, error) { return full, nil })
	require.NoError(t, err)
	id, err := m.UserID(e.ctx, 7, "ann")
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
	assert.Equal(t, "ann-placeholder", u.Name)
	assert.Equal(t, full, u.FullName)
	assert.Equal(t, user_model.UserTypeRemoteUser, u.Type)
	assert.True(t, u.IsActive)
	assert.True(t, u.ProhibitLogin)
	assert.True(t, u.KeepEmailPrivate)
	assert.False(t, u.AllowCreateOrganization)
	assert.False(t, u.IsRestricted)
	assert.Equal(t, 0, u.MaxRepoCreation)
	assert.Equal(t, structs.VisibleTypePrivate, u.Visibility)
	assert.Equal(t, user_model.EmailNotificationsDisabled, u.EmailNotificationsPreference)
	assert.Equal(t, "ann-placeholder@"+setting.Service.NoReplyAddress, u.Email)
	assert.Empty(t, u.Passwd)

	zero, err := m.UserID(e.ctx, 0, "gone")
	require.NoError(t, err)
	assert.Zero(t, zero)
	none, err := NewMapper(e.ctx, e.owner, host, "gitea", nil)
	require.NoError(t, err)
	assert.Nil(t, none, "a user owner gives no mapper")
	_, err = NewMapper(e.ctx, e.org.AsUser(), strings.Repeat("h", 513), "gitea", nil)
	require.ErrorContains(t, err, "too long")

	row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{UserID: id})
	req := &slithub_placeholder_model.Reassignment{PlaceholderID: row.ID, TopOrgID: 3, TargetID: e.two.ID, State: slithub_placeholder_model.StateCompleted}
	require.NoError(t, db.Insert(e.ctx, req))
	got := func() int64 {
		v, err := e.mapper(t).UserID(e.ctx, 7, "ann")
		require.NoError(t, err)
		return v
	}
	assert.Equal(t, e.two.ID, got())
	for _, state := range []string{slithub_placeholder_model.StateRevoked, slithub_placeholder_model.StateRejected, slithub_placeholder_model.StateCancelled} {
		_, err = db.GetEngine(e.ctx).ID(req.ID).Cols("state").Update(&slithub_placeholder_model.Reassignment{State: state})
		require.NoError(t, err)
		assert.Equal(t, id, got(), state)
	}
	_, err = db.GetEngine(e.ctx).ID(req.ID).Cols("state").Update(&slithub_placeholder_model.Reassignment{State: slithub_placeholder_model.StateCompleted})
	require.NoError(t, err)
	_, err = db.GetEngine(e.ctx).ID(e.two.ID).Cols("prohibit_login").Update(&user_model.User{ProhibitLogin: true})
	require.NoError(t, err)
	assert.Equal(t, id, got(), "a prohibited target gives the placeholder")

	_, err = db.GetEngine(e.ctx).ID(e.two.ID).Cols("prohibit_login").Update(&user_model.User{})
	require.NoError(t, err)
	assert.Equal(t, e.two.ID, got())
	_, err = db.GetEngine(e.ctx).ID(req.ID).Cols("target_id").Update(&slithub_placeholder_model.Reassignment{TargetID: 999999})
	require.NoError(t, err)
	assert.Equal(t, id, got(), "a deleted target gives the placeholder")

	_, err = db.GetEngine(e.ctx).ID(id).Delete(new(user_model.User))
	require.NoError(t, err)
	_, err = db.GetEngine(e.ctx).Where("uid = ?", id).Delete(new(user_model.EmailAddress))
	require.NoError(t, err)
	again := got()
	assert.NotEqual(t, id, again)
	assert.Equal(t, again, unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{ID: row.ID}).UserID)

	defer test.MockVariableValue(&setting.Service.AllowedUserVisibilityModesSlice, setting.AllowedVisibility([]bool{true, true, false}))()
	id, err = e.mapper(t).UserID(e.ctx, 8, "bea")
	require.NoError(t, err)
	assert.Equal(t, structs.VisibleTypeLimited, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}).Visibility)

	// a subgroup maps into its top-level organisation
	defer grouptree.Replace(nil, nil, nil)
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3, Segment: "sub"}}, map[int64]string{3: "org3"}, nil)
	assert.EqualValues(t, 3, TopOrgID(6))
}

func TestMapperConcurrent(t *testing.T) {
	e := setup(t)
	ids := make([]int64, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range ids {
		m := e.mapper(t)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ids[i], errs[i] = m.UserID(e.ctx, 7, "ann")
		}(i)
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	assert.Equal(t, ids[0], ids[1])
	unittest.AssertCount(t, &user_model.User{Type: user_model.UserTypeRemoteUser}, 1)
	unittest.AssertCount(t, new(slithub_placeholder_model.Placeholder), 1)
}

func TestMapperLoginRace(t *testing.T) {
	e := setup(t)
	m := e.mapper(t)
	m.preCreate = func(name string) {
		m.preCreate = nil
		require.NoError(t, user_model.AdminCreateUser(e.ctx, &user_model.User{Name: name, Email: "race@example.com"}, &user_model.Meta{}))
	}
	id, err := m.UserID(e.ctx, 7, "ann")
	require.NoError(t, err)
	assert.Equal(t, "ann-placeholder-2", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}).Name)
}

func TestMapperNoReplyAddressUsed(t *testing.T) {
	e := setup(t)
	require.NoError(t, user_model.AdminCreateUser(e.ctx,
		&user_model.User{Name: "squatter", Email: "ann-placeholder@" + setting.Service.NoReplyAddress}, &user_model.Meta{}))
	a, _ := e.placeholder(t, 7, "ann")
	assert.Equal(t, "ann-placeholder-2", a.Name)
}

func TestRecordMembersTwice(t *testing.T) {
	e := setup(t)
	require.NoError(t, e.mapper(t).RecordMembers(e.ctx, 3, []Member{{SourceID: 7, Username: "ann", Permission: "write"}}))
	require.NoError(t, e.mapper(t).RecordMembers(e.ctx, 3, []Member{{SourceID: 7, Username: "ann", Permission: "read"}}))
	unittest.AssertCount(t, new(slithub_placeholder_model.Membership), 1)
	assert.Equal(t, 1, unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Membership{RepoID: 3}).AccessMode)
}

func TestRequestChecks(t *testing.T) {
	e := setup(t)
	a, _ := e.placeholder(t, 7, "ann")
	b, _ := e.placeholder(t, 8, "bea")
	req := func(ref, target string) (*RequestView, error) { return Request(e.ctx, e.owner, e.org, ref, target) }

	_, err := req("999999", e.two.Name)
	require.ErrorContains(t, err, "not found")
	_, err = Request(e.ctx, e.two, e.org, a.Name, e.two.Name)
	require.ErrorContains(t, err, "Must be an organization owner")

	bot := func(name, level string, orgID int64) string {
		u := &user_model.User{Name: name, Email: name + "@example.com", Type: user_model.UserTypeBot}
		require.NoError(t, user_model.AdminCreateUser(e.ctx, u, &user_model.Meta{}))
		if level != "" {
			require.NoError(t, serviceaccount.Insert(e.ctx, &serviceaccount.ServiceAccount{UserID: u.ID, Level: level, OrgID: orgID, CreatedBy: 2}))
		}
		return name
	}
	person := func(name string, visibility structs.VisibleType, prohibit bool) string {
		u := &user_model.User{Name: name, Email: name + "@example.com", ProhibitLogin: prohibit}
		require.NoError(t, user_model.AdminCreateUser(e.ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{Visibility: &visibility}))
		return name
	}
	reserved := person("reserved1", structs.VisibleTypePublic, false)
	_, err = db.GetEngine(e.ctx).Where("lower_name = ?", reserved).Cols("type").Update(&user_model.User{Type: user_model.UserTypeUserReserved})
	require.NoError(t, err)
	for target, reason := range map[string]string{
		reserved:      "no such user",
		"nobody-here": "no such user",
		"org6":        "is an organisation",
		b.Name:        "is a placeholder",
		bot("otherbot", serviceaccount.LevelOrg, 6):         "is a bot outside this organisation",
		bot("appbot", "", 0):                                "is a bot outside this organisation",
		person("barred", structs.VisibleTypePublic, true):   "cannot sign in",
		person("hidden", structs.VisibleTypePrivate, false): "no such user",
		"privated_org": "no such user",
	} {
		_, err := req(a.Name, target)
		require.ErrorContains(t, err, "target "+target+" cannot take a placeholder: "+reason+" (rule placeholder_target)")
	}

	// a placeholder of another organisation is private: unknown to an owner, refused by kind to an administrator
	foreign := &user_model.User{Name: "other-placeholder", Email: "other-placeholder@example.com", Type: user_model.UserTypeRemoteUser}
	require.NoError(t, user_model.AdminCreateUser(e.ctx, foreign, &user_model.Meta{}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	_, err = Request(e.ctx, admin, e.org, a.Name, foreign.Name)
	require.ErrorContains(t, err, "cannot take a placeholder: is a placeholder (rule placeholder_target)")
	inactive := person("asleep", structs.VisibleTypePublic, false)
	_, err = db.GetEngine(e.ctx).Where("lower_name = ?", inactive).Cols("is_active").Update(&user_model.User{})
	require.NoError(t, err)
	_, err = req(a.Name, inactive)
	require.ErrorContains(t, err, "cannot sign in (rule placeholder_target)")
	// the placeholder reference is checked before the target
	_, err = req("999999", "nobody-here")
	require.ErrorContains(t, err, "not found")
	require.NotContains(t, err.Error(), "placeholder_target")

	_, err = req(a.Name, e.two.Name)
	require.NoError(t, err)
	_, err = req(a.Name, "nobody-here") // the target is checked before the 409 rules
	require.ErrorContains(t, err, "rule placeholder_target")
	_, err = req(a.Name, "user4")
	require.ErrorContains(t, err, "rule placeholder_one_target")
	_, err = req(b.Name, e.two.Name)
	require.ErrorContains(t, err, e.two.Name+" already takes placeholder "+a.Name+" of source "+host+" (rule placeholder_one_per_source)")
	r, err := req(b.Name, "user4")
	require.NoError(t, err)
	require.NoError(t, Report(e.ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}), r.ID))
	_, err = req(b.Name, "user4")
	require.ErrorContains(t, err, "rule placeholder_reported")
	_, err = req(a.Name, "user4") // one_target comes before reported and one_per_source
	require.ErrorContains(t, err, "rule placeholder_one_target")
}

func TestServiceAccountCompletes(t *testing.T) {
	e := setup(t)
	a, _ := e.placeholder(t, 7, "ann")
	u := &user_model.User{Name: "orgbot", Email: "orgbot@example.com", Type: user_model.UserTypeBot}
	require.NoError(t, user_model.AdminCreateUser(e.ctx, u, &user_model.Meta{}))
	require.NoError(t, serviceaccount.Insert(e.ctx, &serviceaccount.ServiceAccount{UserID: u.ID, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 2}))
	r, err := Request(e.ctx, e.owner, e.org, a.Name, u.Name)
	require.NoError(t, err)
	assert.Equal(t, slithub_placeholder_model.StateCompleted, r.State)
}

func TestTransitions(t *testing.T) {
	e := setup(t)
	a, _ := e.placeholder(t, 7, "ann")
	b, _ := e.placeholder(t, 8, "bea")
	four := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	activity := &issues_model.Issue{RepoID: 1, Index: 9001, PosterID: a.ID, Title: "stays"}
	require.NoError(t, db.Insert(e.ctx, activity))
	r, err := Request(e.ctx, e.owner, e.org, a.Name, e.two.Name)
	require.NoError(t, err)
	require.ErrorContains(t, Accept(e.ctx, e.owner, r.ID), "not found")
	require.ErrorContains(t, Accept(e.ctx, four, r.ID), "not found")
	require.ErrorContains(t, Revoke(e.ctx, e.two, r.ID), "the reassignment is not completed (rule placeholder_state)")
	stale := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Reassignment{ID: r.ID})
	require.NoError(t, Cancel(e.ctx, e.owner, e.org, a.Name))
	require.ErrorContains(t, Cancel(e.ctx, e.owner, e.org, a.Name), "the reassignment is not pending")
	require.ErrorContains(t, Accept(e.ctx, e.two, r.ID), "the reassignment is not pending")
	// a row loaded before the cancel cannot complete it
	require.ErrorContains(t, transition(e.ctx, stale, slithub_placeholder_model.StatePending, slithub_placeholder_model.StateCompleted, false), "not pending")
	unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Reassignment{ID: r.ID, State: slithub_placeholder_model.StateCancelled})
	unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: activity.ID, PosterID: a.ID}) // no activity moved
	// two cancelled rows do not collide
	r2, err := Request(e.ctx, e.owner, e.org, b.Name, four.Name)
	require.NoError(t, err)
	require.NoError(t, Cancel(e.ctx, e.owner, e.org, b.Name))
	require.NotEqual(t, r.ID, r2.ID)

	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, target := range []string{e.two.Name, four.Name} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = Request(e.ctx, e.owner, e.org, a.Name, target)
		}()
	}
	wg.Wait()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	require.ErrorContains(t, errs[1], "rule placeholder_one_target")
}

func TestComplete(t *testing.T) {
	e := setup(t)
	a, row := e.placeholder(t, 7, "ann")
	own := &issues_model.Issue{RepoID: 1, Index: 9001, PosterID: a.ID, Title: "own"}
	ownPull := &issues_model.Issue{RepoID: 1, Index: 9004, PosterID: a.ID, Title: "own pull", IsPull: true}
	require.NoError(t, db.Insert(e.ctx, ownPull))
	other := &issues_model.Issue{RepoID: 1, Index: 9002, PosterID: e.owner.ID, Title: "other", IsPull: true}
	require.NoError(t, db.Insert(e.ctx, own, other))
	comment := &issues_model.Comment{PosterID: a.ID, IssueID: other.ID}
	review := &issues_model.Review{ReviewerID: a.ID, IssueID: other.ID}
	dup := &issues_model.Reaction{Type: "+1", IssueID: own.ID, UserID: a.ID}
	mine := &issues_model.Reaction{Type: "+1", IssueID: own.ID, UserID: e.two.ID}
	moved := &issues_model.Reaction{Type: "heart", IssueID: own.ID, UserID: a.ID}
	release := &repo_model.Release{RepoID: 1, PublisherID: a.ID, TagName: "ph", LowerTagName: "ph"}
	history := &issues_model.ContentHistory{PosterID: a.ID, IssueID: own.ID}
	kept := &issues_model.Issue{RepoID: 1, Index: 9003, PosterID: e.owner.ID, Title: "kept"}
	require.NoError(t, db.Insert(e.ctx, comment, review, dup, mine, moved, release, history, kept))

	var ids []int64
	require.NoError(t, db.WithTx(e.ctx, func(ctx context.Context) (err error) {
		ids, err = moveActivity(ctx, row.UserID, e.two.ID)
		return err
	}))
	assert.ElementsMatch(t, []int64{own.ID, ownPull.ID, other.ID}, ids)
	unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: own.ID, PosterID: e.two.ID})
	unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: kept.ID, PosterID: e.owner.ID})
	unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{ID: comment.ID, PosterID: e.two.ID})
	unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: review.ID, ReviewerID: e.two.ID})
	unittest.AssertNotExistsBean(t, &issues_model.Reaction{ID: dup.ID})
	unittest.AssertExistsAndLoadBean(t, &issues_model.Reaction{ID: moved.ID, UserID: e.two.ID})
	unittest.AssertExistsAndLoadBean(t, &repo_model.Release{ID: release.ID, PublisherID: e.two.ID})
	unittest.AssertExistsAndLoadBean(t, &issues_model.ContentHistory{ID: history.ID, PosterID: e.two.ID})
}

func TestMapperFinish(t *testing.T) {
	e := setup(t)
	m := e.mapper(t)
	id, err := m.UserID(e.ctx, 7, "ann")
	require.NoError(t, err)
	a := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
	r, err := Request(e.ctx, e.owner, e.org, a.Name, e.two.Name)
	require.NoError(t, err)
	issue := &issues_model.Issue{RepoID: 1, Index: 9001, PosterID: id, Title: "late"}
	require.NoError(t, db.Insert(e.ctx, issue))
	require.NoError(t, m.Finish(e.ctx))
	unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: issue.ID, PosterID: id}) // control: pending
	_, err = db.GetEngine(e.ctx).ID(r.ID).Cols("state").Update(&slithub_placeholder_model.Reassignment{State: slithub_placeholder_model.StateCompleted})
	require.NoError(t, err)
	require.NoError(t, m.Finish(e.ctx))
	unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: issue.ID, PosterID: e.two.ID})
}

func TestNotCounted(t *testing.T) {
	e := setup(t)
	active := &user_model.CountUserFilter{IsActive: optional.Some(true)}
	all, some := user_model.CountUsers(e.ctx, nil), user_model.CountUsers(e.ctx, active)
	e.placeholder(t, 7, "ann")
	assert.Equal(t, all, user_model.CountUsers(e.ctx, nil))
	assert.Equal(t, some, user_model.CountUsers(e.ctx, active))
}

func TestSignInRefused(t *testing.T) {
	e := setup(t)
	defer test.MockVariableValue(&setting.Service.EnableBasicAuth, true)()
	a, _ := e.placeholder(t, 7, "ann")
	fresh := &user_model.User{Name: "freshone", Email: "freshone@example.com", Passwd: "Pw-fresh-aA1!"} // secret-scan:fixture (dummy)
	require.NoError(t, user_model.AdminCreateUser(e.ctx, fresh, &user_model.Meta{}))
	// the hash of a real password, written directly onto the placeholder
	_, err := db.GetEngine(e.ctx).ID(a.ID).Cols("passwd", "passwd_hash_algo", "salt").Update(fresh)
	require.NoError(t, err)

	for _, c := range []struct {
		u  *user_model.User
		ok bool
	}{{a, false}, {fresh, true}} {
		for _, name := range []string{c.u.Name, c.u.Email} {
			_, _, err := auth_service.UserSignIn(e.ctx, name, "Pw-fresh-aA1!")
			assert.Equal(t, c.ok, err == nil, name)
			if !c.ok {
				assert.True(t, user_model.IsErrUserNotExist(err), "%v", err)
			}
		}
		req := httptest.NewRequest("GET", "/api/v1/user", nil).WithContext(e.ctx)
		req.SetBasicAuth(c.u.Name, "Pw-fresh-aA1!")
		u, err := (&auth_service.Basic{}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
		assert.Equal(t, c.ok, u != nil, c.u.Name)
		if !c.ok {
			assert.True(t, user_model.IsErrUserNotExist(err), "%v", err)
		}
	}
}

func TestRefuseAccountEdit(t *testing.T) {
	err := RefuseAccountEdit(&user_model.User{Name: "a-placeholder", Type: user_model.UserTypeRemoteUser})
	require.EqualError(t, err, "placeholder a-placeholder cannot be edited; reassign it from its organisation (rule placeholder_account)")
	assert.NoError(t, RefuseAccountEdit(&user_model.User{Type: user_model.UserTypeIndividual}))
	assert.NoError(t, RefuseAccountEdit(&user_model.User{Type: user_model.UserTypeBot}))
	assert.NoError(t, RefuseAccountEdit(nil))
}

func TestListAfterTransfer(t *testing.T) {
	e := setup(t)
	a, _ := e.placeholder(t, 7, "ann")
	_, err := Request(e.ctx, e.owner, e.org, a.Name, e.two.Name)
	require.NoError(t, err)
	defer grouptree.Replace(nil, nil, nil)
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 6, Segment: "moved"}, {OrgID: 7, ParentID: 6, Segment: "empty"}}, map[int64]string{6: "org6"}, nil)
	ok, err := Manages(e.ctx, 3)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = Manages(e.ctx, 7)
	require.NoError(t, err)
	assert.False(t, ok, "control: a subgroup without rows")
	// e.two owns organisation 6, the new parent, and no team of organisation 3
	rows, total, err := List(e.ctx, e.two, e.org, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Len(t, rows, 1)
	_, _, err = List(e.ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}), e.org, db.ListOptions{Page: 1, PageSize: 10})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	require.NoError(t, Cancel(e.ctx, e.two, e.org, a.Name))
}

func TestListHidesForeignRepository(t *testing.T) {
	e := setup(t)
	_, row := e.placeholder(t, 7, "ann")
	// repository 3 belongs to the organisation; repository 7 is private and belongs to user 10
	require.NoError(t, db.Insert(e.ctx,
		&slithub_placeholder_model.Membership{PlaceholderID: row.ID, RepoID: 3, AccessMode: 2},
		&slithub_placeholder_model.Membership{PlaceholderID: row.ID, RepoID: 7, AccessMode: 2}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	for doer, want := range map[*user_model.User]int{e.owner: 1, admin: 2} {
		rows, _, err := List(e.ctx, doer, e.org, db.ListOptions{Page: 1, PageSize: 10})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Len(t, rows[0].Memberships, want, doer.Name)
	}
}

func TestPages(t *testing.T) {
	e := setup(t)
	for i, name := range []string{"ann", "bea"} {
		a, _ := e.placeholder(t, int64(7+i), name)
		_, err := Request(e.ctx, e.owner, e.org, a.Name, []string{e.two.Name, "user4"}[i])
		require.NoError(t, err)
		require.NoError(t, Cancel(e.ctx, e.owner, e.org, a.Name))
		_, err = Request(e.ctx, e.owner, e.org, a.Name, e.two.Name)
		require.NoError(t, err)
		require.NoError(t, Cancel(e.ctx, e.owner, e.org, a.Name))
	}
	one := db.ListOptions{Page: 1, PageSize: 1}
	rows, total, err := List(e.ctx, e.owner, e.org, one)
	require.NoError(t, err)
	assert.Len(t, rows, 1)
	assert.EqualValues(t, 2, total)
	mine, total, err := Requests(e.ctx, e.two, 0, one)
	require.NoError(t, err)
	assert.Len(t, mine, 1)
	assert.EqualValues(t, 3, total)
}
