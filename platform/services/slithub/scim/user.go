// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	slithub_auditmeta "gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_signin "gitea.dev/services/slithub/signin"
	slithub_userrename "gitea.dev/services/slithub/userrename"
	user_service "gitea.dev/services/user"

	"xorm.io/builder"
)

// Endpoint is the SCIM base URL shown on the panel and used in meta.location (D13).
func Endpoint() string {
	return setting.AppURL + "api/v1/scim/v2"
}

// toUser renders u and its mapping as a SCIM User (D7).
func toUser(u *user_model.User, m *slithub_scim_model.Mapping) *structs.SlithubSCIMUser {
	active := m.DeprovisionedUnix == 0
	id := strconv.FormatInt(u.ID, 10)
	return &structs.SlithubSCIMUser{
		Schemas: []string{SchemaUser}, ID: id, ExternalID: m.ExternalID, UserName: cmpOr(m.UserName, u.Name),
		DisplayName: u.FullName, Name: &structs.SlithubSCIMName{Formatted: u.FullName},
		Emails: []structs.SlithubSCIMEmail{{Value: u.Email, Primary: true}}, Active: &active,
		Meta: &structs.SlithubSCIMMeta{ResourceType: "User", Location: Endpoint() + "/Users/" + id},
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// emailsOf returns the request e-mails, primary first, without blanks or repeats.
func emailsOf(in []structs.SlithubSCIMEmail) []string {
	var primary, rest []string
	seen := map[string]bool{}
	for _, e := range in {
		v := strings.TrimSpace(e.Value)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		if e.Primary {
			primary = append(primary, v)
		} else {
			rest = append(rest, v)
		}
	}
	return append(primary, rest...)
}

func displayNameOf(in *structs.SlithubSCIMUser) string {
	if in.DisplayName != "" {
		return in.DisplayName
	}
	if in.Name != nil {
		if in.Name.Formatted != "" {
			return in.Name.Formatted
		}
		return strings.TrimSpace(in.Name.GivenName + " " + in.Name.FamilyName)
	}
	return ""
}

// noReply reports whether email is under the no-reply domain (D10: never matched).
func noReply(email string) bool {
	return strings.HasSuffix(strings.ToLower(email), strings.ToLower("@"+setting.Service.NoReplyAddress))
}

// match finds an individual user owning one of the activated e-mails (D10).
func match(ctx context.Context, emails []string) (*user_model.User, error) {
	for _, e := range emails {
		if noReply(e) {
			continue
		}
		u, err := user_model.GetUserByEmail(ctx, e)
		if user_model.IsErrUserNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if u.Type == user_model.UserTypeIndividual {
			return u, nil
		}
	}
	return nil, nil
}

func externalTaken(ctx context.Context, externalID string, userID int64) error {
	other, err := slithub_scim_model.GetByExternal(ctx, slithub_scim_model.KindUser, externalID)
	if err != nil {
		return err
	}
	if other != nil && other.LocalID != userID {
		return newErr(http.StatusConflict, scimTypeUnique, "externalId: rule unique: the externalId is mapped to another user")
	}
	return nil
}

func userEvent(u *user_model.User, externalID string) map[string]any {
	return map[string]any{"user_id": u.ID, "name": u.Name, "external_id": externalID}
}

// CreateUser provisions a user (015 #1, 016 #1, #2, 017 #3, 019 #2, #4); linked reports a match by e-mail.
func CreateUser(ctx context.Context, doer *user_model.User, in *structs.SlithubSCIMUser) (*structs.SlithubSCIMUser, bool, error) {
	if err := mayProvision(doer); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(in.UserName) == "" {
		return nil, false, newErr(http.StatusBadRequest, scimTypeValue, "userName: rule required: userName is required")
	}
	emails := emailsOf(in.Emails)
	if len(emails) == 0 {
		return nil, false, newErr(http.StatusBadRequest, scimTypeValue, "emails: rule required: at least one e-mail is required")
	}
	active := in.Active == nil || *in.Active

	found, err := match(ctx, emails)
	if err != nil {
		return nil, false, err
	}
	if found != nil {
		u, err := link(ctx, doer, found, in, active)
		return u, true, err
	}
	if err := externalTaken(ctx, in.ExternalID, 0); err != nil {
		return nil, false, err
	}

	u, err := db.WithTx2(ctx, func(ctx context.Context) (*user_model.User, error) {
		name, err := Username(ctx, in.UserName)
		if err != nil {
			return nil, err
		}
		u := &user_model.User{Name: name, Email: emails[0], FullName: displayNameOf(in), Passwd: slithub_signin.GeneratedPassword(), MustChangePassword: false}
		// D17: the IdP vouches for the address, so no confirmation step
		if err := user_model.AdminCreateUser(ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(true)}); err != nil {
			if user_model.IsErrEmailAlreadyUsed(err) {
				return nil, newErr(http.StatusConflict, scimTypeUnique, "emails: rule unique: the e-mail is already used by another account")
			}
			if errors.Is(err, util.ErrInvalidArgument) {
				return nil, newErr(http.StatusBadRequest, scimTypeValue, "emails: rule valid: the e-mail is not valid")
			}
			return nil, err
		}
		if err := slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: u.ID, ExternalID: in.ExternalID, UserName: in.UserName}); err != nil {
			return nil, err
		}
		return u, slithub_audit.RecordTx(ctx, doer, ActionUserCreate, audit.ScopeFromUser(u), nil, userEvent(u, in.ExternalID))
	})
	if err != nil {
		return nil, false, err
	}
	WelcomeIfManaged(ctx, u, false)
	if !active {
		if err := Deprovision(ctx, doer, u.ID); err != nil {
			return nil, false, err
		}
	}
	out, err := GetUser(ctx, doer, u.ID)
	return out, false, err
}

// mayManage refuses a site administrator or an account of another sign-in source (D-82).
func mayManage(u *user_model.User) error {
	if u.IsAdmin || u.LoginSource != 0 {
		return newErr(http.StatusConflict, scimTypeUnique, "account: rule linkable: SCIM does not manage a site administrator or an account of another sign-in source")
	}
	return nil
}

// reject records a refused identity rewrite of an account SCIM may not manage (X12-01, D-82), in its own transaction;
// never the IdP value (D18). A failing record is logged and the refusal still answers.
func reject(ctx context.Context, doer, u *user_model.User, what string) {
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionUserReject, audit.ScopeFromUser(u), map[string]any{}, map[string]any{"refused": what, "rule": "linkable"})
	}); err != nil {
		log.Error("scim: recording a refusal of account %d: %s", u.ID, slithub_auditmeta.FailureClass(err))
	}
}

// link maps an existing account matched by e-mail (D10, 016 #2) or re-adds a mapped one (017 #3).
func link(ctx context.Context, doer, u *user_model.User, in *structs.SlithubSCIMUser, active bool) (*structs.SlithubSCIMUser, error) {
	if err := mayManage(u); err != nil {
		return nil, err
	}
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, u.ID)
	if err != nil {
		return nil, err
	}
	if m != nil && m.ExternalID != "" && in.ExternalID != "" && m.ExternalID != in.ExternalID {
		return nil, newErr(http.StatusConflict, scimTypeUnique, "emails: rule unique: the account is mapped to another externalId")
	}
	if err := externalTaken(ctx, in.ExternalID, u.ID); err != nil {
		return nil, err
	}
	if m == nil {
		err = db.WithTx(ctx, func(ctx context.Context) error {
			if err := slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: u.ID, ExternalID: in.ExternalID, UserName: in.UserName}); err != nil {
				return err
			}
			if dn := displayNameOf(in); dn != "" && dn != u.FullName {
				if err := user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{FullName: optional.Some(dn)}); err != nil {
					return err
				}
			}
			return slithub_audit.RecordTx(ctx, doer, ActionUserLink, audit.ScopeFromUser(u), nil, userEvent(u, in.ExternalID))
		})
		if err != nil {
			return nil, err
		}
	} else if m.ExternalID == "" && in.ExternalID != "" {
		err = db.WithTx(ctx, func(ctx context.Context) error {
			m.ExternalID = in.ExternalID
			if err := slithub_scim_model.Update(ctx, m, "external_id"); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, doer, ActionUserUpdate, audit.ScopeFromUser(u), map[string]any{"external_id": ""}, map[string]any{"external_id": in.ExternalID})
		})
		if err != nil {
			return nil, err
		}
	}
	if active {
		if err := Reinstate(ctx, doer, u.ID); err != nil {
			return nil, err
		}
	} else if err := Deprovision(ctx, doer, u.ID); err != nil {
		return nil, err
	}
	return GetUser(ctx, doer, u.ID)
}

// load returns a mapped user, or the 404 SCIM error.
func load(ctx context.Context, id int64) (*user_model.User, *slithub_scim_model.Mapping, error) {
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, id)
	if err != nil {
		return nil, nil, err
	}
	if m == nil {
		return nil, nil, errNotFound()
	}
	u, err := user_model.GetUserByID(ctx, id)
	if user_model.IsErrUserNotExist(err) {
		return nil, nil, errNotFound()
	}
	return u, m, err
}

// loadLocked is load inside a transaction, after the administrator lock and the row lock of the account.
func loadLocked(ctx context.Context, id int64) (*user_model.User, *slithub_scim_model.Mapping, error) {
	if err := adminflag.LockTarget(ctx, &user_model.User{ID: id}); err != nil && !user_model.IsErrUserNotExist(err) {
		return nil, nil, err
	}
	return load(ctx, id)
}

// GetUser returns the SCIM User id.
func GetUser(ctx context.Context, doer *user_model.User, id int64) (*structs.SlithubSCIMUser, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	u, m, err := load(ctx, id)
	if err != nil {
		return nil, err
	}
	return toUser(u, m), nil
}

var filterRe = regexp.MustCompile(`^\s*([A-Za-z.]+)\s+(?i:eq)\s+"((?:[^"\\]|\\.)*)"\s*$`)

// parseFilter reads `<attr> eq "<value>"` (D7, D14).
func parseFilter(filter string) (attr, value string, err error) {
	sm := filterRe.FindStringSubmatch(filter)
	if sm == nil {
		return "", "", newErr(http.StatusBadRequest, scimTypeFilter, "filter: rule supported: only <attribute> eq \"value\" is supported")
	}
	value, uerr := strconv.Unquote(`"` + sm[2] + `"`)
	if uerr != nil {
		value = sm[2]
	}
	return strings.ToLower(sm[1]), value, nil
}

// page applies the 1-based startIndex and the count cap of scim.page_max (D6).
func page(startIndex, count int) (start, n int) {
	maxN := int(registry.Int(registry.KeySCIMPageMax, instance))
	if count < 0 || count > maxN {
		count = maxN
	}
	return max(startIndex, 1) - 1, count
}

func listResponse(total int64, start int, res []any) *structs.SlithubSCIMListResponse {
	return &structs.SlithubSCIMListResponse{Schemas: []string{SchemaList}, TotalResults: total, StartIndex: start + 1, ItemsPerPage: len(res), Resources: res}
}

// ListUsers lists mapped users (018 #2); count < 0 means the cap.
func ListUsers(ctx context.Context, doer *user_model.User, filter string, startIndex, count int) (*structs.SlithubSCIMListResponse, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	var cond builder.Cond
	if filter != "" {
		attr, value, err := parseFilter(filter)
		if err != nil {
			return nil, err
		}
		switch attr {
		case "username":
			cond = builder.Eq{"user_name": value}
			if u, err := user_model.GetUserByName(ctx, value); err == nil {
				cond = builder.Or(cond, builder.Eq{"local_id": u.ID})
			}
		case "externalid":
			cond = builder.Eq{"external_id": value}
		case "emails.value", "emails":
			cond = builder.Eq{"local_id": int64(0)}
			if u, err := user_model.GetUserByEmail(ctx, value); err == nil {
				cond = builder.Eq{"local_id": u.ID}
			}
		default:
			return nil, newErr(http.StatusBadRequest, scimTypeFilter, "filter: rule supported: attribute %q cannot be filtered", attr)
		}
	}
	start, n := page(startIndex, count)
	rows, total, err := slithub_scim_model.List(ctx, slithub_scim_model.KindUser, cond, start, n)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(rows))
	for _, m := range rows {
		u, err := user_model.GetUserByID(ctx, m.LocalID)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				continue
			}
			return nil, err
		}
		res = append(res, toUser(u, m))
	}
	return listResponse(total, start, res), nil
}

// change is the set of attributes a PATCH or PUT writes (D7).
type change struct {
	fullName, userName, email, externalID *string
	active                                *bool
}

func strVal(raw json.RawMessage) (string, bool) {
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

func boolVal(raw json.RawMessage) (bool, bool) {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, true
	}
	if s, ok := strVal(raw); ok { // some IdPs send "True"/"False"
		if v, err := strconv.ParseBool(s); err == nil {
			return v, true
		}
	}
	return false, false
}

func emailVal(raw json.RawMessage) (string, bool) {
	if s, ok := strVal(raw); ok {
		return s, s != ""
	}
	var list []structs.SlithubSCIMEmail
	if json.Unmarshal(raw, &list) == nil {
		if e := emailsOf(list); len(e) > 0 {
			return e[0], true
		}
	}
	return "", false
}

// set applies one attribute of a PATCH to c; unknown attributes are ignored (D7).
func (c *change) set(path string, raw json.RawMessage) error {
	bad := func() error {
		return newErr(http.StatusBadRequest, scimTypeValue, "%s: rule type: the value has the wrong type", path)
	}
	switch p := strings.ToLower(path); {
	case p == "displayname" || p == "name.formatted":
		s, ok := strVal(raw)
		if !ok {
			return bad()
		}
		c.fullName = &s
	case p == "name":
		var n structs.SlithubSCIMName
		if json.Unmarshal(raw, &n) != nil {
			return bad()
		}
		if s := cmpOr(n.Formatted, strings.TrimSpace(n.GivenName+" "+n.FamilyName)); s != "" && c.fullName == nil {
			c.fullName = &s
		}
	case p == "username":
		s, ok := strVal(raw)
		if !ok || s == "" {
			return bad()
		}
		c.userName = &s
	case p == "externalid":
		s, ok := strVal(raw)
		if !ok {
			return bad()
		}
		c.externalID = &s
	case p == "active":
		b, ok := boolVal(raw)
		if !ok {
			return bad()
		}
		c.active = &b
	case strings.HasPrefix(p, "emails"):
		if s, ok := emailVal(raw); ok {
			c.email = &s
		}
	}
	return nil
}

// UpdateUser applies a SCIM PATCH (015 #2, #3, 017 #3).
func UpdateUser(ctx context.Context, doer *user_model.User, id int64, ops []structs.SlithubSCIMPatchOp) (*structs.SlithubSCIMUser, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	c := &change{}
	for _, op := range ops {
		switch strings.ToLower(op.Op) {
		case "add", "replace":
		case "remove":
			continue // shortcut: the mapped attributes are required; removing one changes nothing
		default:
			return nil, newErr(http.StatusBadRequest, scimTypeSyntax, "op: rule supported: op must be add, replace or remove")
		}
		if op.Path != "" {
			if err := c.set(op.Path, op.Value); err != nil {
				return nil, err
			}
			continue
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(op.Value, &obj) != nil {
			return nil, newErr(http.StatusBadRequest, scimTypeSyntax, "value: rule object: a pathless operation needs an object value")
		}
		for k, v := range obj {
			if err := c.set(k, v); err != nil {
				return nil, err
			}
		}
	}
	return applyChange(ctx, doer, id, c)
}

// ReplaceUser applies a SCIM PUT (015 #2, #3, 017 #3).
func ReplaceUser(ctx context.Context, doer *user_model.User, id int64, in *structs.SlithubSCIMUser) (*structs.SlithubSCIMUser, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	c := &change{externalID: &in.ExternalID}
	active := in.Active == nil || *in.Active
	c.active = &active
	if dn := displayNameOf(in); dn != "" {
		c.fullName = &dn
	}
	if in.UserName != "" {
		c.userName = &in.UserName
	}
	if e := emailsOf(in.Emails); len(e) > 0 {
		c.email = &e[0]
	}
	return applyChange(ctx, doer, id, c)
}

// Swapped by tests: the transaction of applyChange, and how long its settlement waits for each lock.
var (
	changeTx   = db.WithTx
	settleWait = 10 * time.Second
)

// Steps of a change, named in the log when it ends there (contract X17g 4.5).
const (
	stepLock    = "lock"
	stepProfile = "profile"
	stepName    = "name"
	stepAddress = "address"
	stepMapping = "mapping"
	stepEvent   = "event"
	stepFiles   = "files"
	stepCommit  = "commit"
	stepActive  = "active"
	stepRead    = "read"
	stepCache   = "cache"
)

var (
	// errChange is the whole answer to a change that failed for an internal reason.
	errChange = errors.New("scim: the change of the user could not be completed")
	// errOuterTx refuses the transaction of a caller: only the owner of the commit knows whether the change was stored.
	errOuterTx = errors.New("a SCIM change needs its own transaction")
	// errAddressEvent ends a change whose address event could not be written; the writer itself reports no error.
	errAddressEvent = errors.New("the change was rolled back because an audit event could not be written")
)

// changeRun is one run of applyChange: the step it reached and, after a rename began, the move of the directory.
type changeRun struct {
	step string
	move *slithub_userrename.Move
}

// applyChange stores a change completely or not at all, also on disk (contract X17g). No answer and no log line of it
// holds the IdP userName, a name, an address, a path or a database error.
func applyChange(ctx context.Context, doer *user_model.User, id int64, c *change) (*structs.SlithubSCIMUser, error) {
	run := &changeRun{step: stepLock}
	if db.InTransaction(ctx) {
		return nil, changeAnswer(id, run.step, errOuterTx)
	}
	if err := ctx.Err(); err != nil { // the transaction does not follow the request, so an ended one would be stored
		return nil, changeAnswer(id, run.step, err)
	}
	ctx = slithub_auditmeta.WithSafeFailures(ctx)

	var refused *user_model.User
	what := ""
	err := changeTx(ctx, func(ctx context.Context) error {
		// A rename takes the tree version row before the account and its repositories, as every tree writer does; the
		// administrator lock comes first (X17f 2). Decided without reading the account (X17c, A-311).
		if c.userName != nil {
			if err := adminflag.Lock(ctx); err != nil {
				return err
			}
			if err := slithub_group_model.LockVersion(ctx); err != nil {
				return err
			}
		}
		u, m, err := loadLocked(ctx, id)
		if err != nil {
			return err
		}
		if what = rewrites(u, m, c); what != "" {
			if err := mayManage(u); err != nil {
				refused = u
				return err
			}
		}
		return run.write(ctx, doer, u, m, c)
	})
	if refused != nil { // after the rollback, so the record stays (X12-01)
		reject(ctx, doer, refused, what)
	}
	if run.move != nil {
		if err != nil {
			run.move.Settle(ctx, settleWait)
		}
		// the rename replaced the group tree in memory before the commit; not Reload, it logs the raw error
		if err := slithub_group_model.Load(context.WithoutCancel(ctx)); err != nil {
			logFailedStep(id, stepCache, err)
		}
	}
	if err != nil {
		return nil, changeAnswer(id, run.step, err)
	}

	if c.active != nil {
		if *c.active {
			err = Reinstate(ctx, doer, id)
		} else {
			err = Deprovision(ctx, doer, id)
		}
		if err != nil {
			return nil, changeAnswer(id, stepActive, err)
		}
	}
	out, err := GetUser(ctx, doer, id)
	if err != nil {
		return nil, changeAnswer(id, stepRead, err)
	}
	return out, nil
}

// rewrites names the part of c that SCIM may change only for an account it manages: userName, primary e-mail or a
// reinstatement; "" when there is none (X12-01, BR-IAM-03-016 #2, BR-IAM-03-017 #3).
func rewrites(u *user_model.User, m *slithub_scim_model.Mapping, c *change) string {
	switch {
	case c.userName != nil && *c.userName != m.UserName:
		return "user_name"
	case c.email != nil && !strings.EqualFold(*c.email, u.Email):
		return "email"
	case c.active != nil && *c.active && m.DeprovisionedUnix != 0:
		return "reinstate"
	}
	return ""
}

// write makes the change inside the transaction: the rows, their events and, as the last step, the directory.
func (run *changeRun) write(ctx context.Context, doer, u *user_model.User, m *slithub_scim_model.Mapping, c *change) error {
	before, after := map[string]any{}, map[string]any{}
	var cols []string
	run.step = stepProfile
	if c.fullName != nil && *c.fullName != u.FullName {
		before["full_name"], after["full_name"] = u.FullName, *c.fullName
		if err := user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{FullName: optional.Some(*c.fullName)}); err != nil {
			return err
		}
	}
	run.step = stepName
	if c.userName != nil && *c.userName != m.UserName {
		after["user_name_changed"] = true // never the IdP userName (D18, X11-07)
		if !strings.EqualFold(normalize(*c.userName), u.Name) {
			name, err := changedUsername(ctx, *c.userName)
			if err != nil {
				return err
			}
			before["name"], after["name"] = u.Name, name
			run.move = slithub_userrename.NewMove(u.ID, u.Name, name)
			if err := slithub_userrename.Rows(ctx, u, name, func(ctx context.Context) error {
				return user_service.RenameUser(ctx, u, name, doer)
			}); err != nil {
				return err
			}
		}
		m.UserName = *c.userName
		cols = append(cols, "user_name")
	}
	run.step = stepAddress
	if c.email != nil && !strings.EqualFold(*c.email, u.Email) {
		if err := user_service.ReplacePrimaryEmailAddress(ctx, u, *c.email); err != nil {
			if user_model.IsErrEmailAlreadyUsed(err) {
				return newErr(http.StatusConflict, scimTypeUnique, "emails: rule unique: the e-mail is already used by another account")
			}
			if errors.Is(err, util.ErrInvalidArgument) {
				return newErr(http.StatusBadRequest, scimTypeValue, "emails: rule valid: the e-mail is not valid")
			}
			return err
		}
		if !db.InTransaction(ctx) {
			return errAddressEvent
		}
		after["email_changed"] = true // never the address (D18)
	}
	run.step = stepMapping
	if c.externalID != nil && *c.externalID != m.ExternalID {
		if err := externalTaken(ctx, *c.externalID, u.ID); err != nil {
			return err
		}
		before["external_id"], after["external_id"] = m.ExternalID, *c.externalID
		m.ExternalID = *c.externalID
		cols = append(cols, "external_id")
	}
	if len(cols) > 0 {
		if err := slithub_scim_model.Update(ctx, m, cols...); err != nil {
			return err
		}
	}
	if len(after) > 0 {
		run.step = stepEvent
		if err := slithub_audit.RecordTx(ctx, doer, ActionUserUpdate, audit.ScopeFromUser(u), before, after); err != nil {
			return err
		}
	}
	if run.move != nil {
		run.step = stepFiles
		if err := run.move.Run(ctx); err != nil {
			return err
		}
	}
	run.step = stepCommit // nothing follows the move except the commit
	return nil
}

// changedUsername is Username for an account that exists. Username quotes the IdP userName when no name is free.
func changedUsername(ctx context.Context, userName string) (string, error) {
	name, err := Username(ctx, userName)
	if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusConflict {
		return "", newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: no free username can be derived")
	}
	return name, err
}

// changeAnswer is the one place that turns an error of applyChange into its answer. It wraps nothing, because the
// router shows and logs the text of what it gets.
func changeAnswer(id int64, step string, err error) error {
	if e, ok := errors.AsType[*Error](err); ok {
		return e
	}
	if e, ok := errors.AsType[*slithub_userrename.Error](err); ok {
		switch e.Code {
		case slithub_userrename.CodeTargetOccupied:
			return newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: files exist under the derived username")
		case slithub_userrename.CodeFilesUnclear:
			return newErr(http.StatusConflict, scimTypeMissing, "userName: rule owned: the repository files of the account need a manual check")
		}
	} else if known := upstreamAnswer(err); known != nil {
		log.Info("scim: change of account %d refused: %s", id, step)
		return known
	}
	logFailedStep(id, step, err)
	return errChange
}

// logFailedStep names the step and the class of an error, never its text.
func logFailedStep(id int64, step string, err error) {
	log.Error("scim: change of account %d failed: %s %s", id, step, slithub_auditmeta.FailureClass(err))
}

// upstreamAnswer gives the upstream errors that the SCIM router knows the same status, type and detail as there
// (respondErr, which would also log the upstream text); nil for every other error.
func upstreamAnswer(err error) *Error {
	switch {
	case errors.Is(err, util.ErrPermissionDenied):
		return newErr(http.StatusForbidden, scimTypeMissing, "doer: rule site_admin: SCIM needs a site administrator")
	case errors.Is(err, util.ErrNotExist):
		return errNotFound()
	case user_model.IsErrUserAlreadyExist(err):
		return newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: the derived username is taken")
	case db.IsErrNameReserved(err), db.IsErrNamePatternNotAllowed(err), db.IsErrNameCharsNotAllowed(err):
		return newErr(http.StatusBadRequest, scimTypeValue, "userName: rule valid: the derived username is not allowed")
	case errors.Is(err, util.ErrAlreadyExist):
		return newErr(http.StatusConflict, scimTypeUnique, "id: rule unique: the resource already exists")
	case errors.Is(err, util.ErrInvalidArgument), errors.Is(err, util.ErrUnprocessableContent):
		return newErr(http.StatusBadRequest, scimTypeValue, "value: rule valid: the value is not accepted")
	}
	return nil
}

// errRolledBack ends a deprovision whose transaction a service closed although it returned no error: that service
// could not write its audit event (contract X17f 4.6).
var errRolledBack = errors.New("the deprovisioning was rolled back because an audit event could not be written")

// Deprovision blocks a SCIM user and removes its memberships; the account stays (015 #3, 017 #1, #2, D11).
func Deprovision(ctx context.Context, doer *user_model.User, id int64) error {
	if err := mayProvision(doer); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		u, m, err := loadLocked(ctx, id)
		if err != nil {
			return err
		}
		if err := mayManage(u); err != nil {
			return err
		}
		if m.DeprovisionedUnix > 0 {
			return nil
		}
		if m.PriorProhibitLogin, err = adminflag.PriorForSCIM(ctx, u); err != nil {
			return err
		}
		blocked := u.ProhibitLogin
		m.PriorIsActive = u.IsActive
		u.IsActive, u.ProhibitLogin = false, true
		if err := user_model.UpdateUserCols(ctx, u, "is_active", "prohibit_login"); err != nil {
			return err
		}
		orgs, err := organization.GetUserOrgsList(ctx, u)
		if err != nil {
			return err
		}
		removed, kept := []string{}, []string{}
		for _, org := range orgs {
			err := org_service.RemoveOrgUser(ctx, org, u)
			if err != nil && !organization.IsErrLastOrgOwner(err) {
				return err
			}
			if !db.InTransaction(ctx) {
				return errRolledBack
			}
			if err != nil {
				kept = append(kept, org.Name)
				continue
			}
			removed = append(removed, org.Name)
		}
		var collabs []*repo_model.Collaboration
		if err := db.GetEngine(ctx).Where("user_id = ?", u.ID).Find(&collabs); err != nil {
			return err
		}
		repos := []string{}
		for _, c := range collabs {
			repo, err := repo_model.GetRepositoryByID(ctx, c.RepoID)
			if err != nil {
				if repo_model.IsErrRepoNotExist(err) {
					continue
				}
				return err
			}
			if err := repo_service.DeleteCollaboration(ctx, repo, u); err != nil {
				return err
			}
			if !db.InTransaction(ctx) {
				return errRolledBack
			}
			repos = append(repos, repo.FullName())
		}
		m.DeprovisionedUnix = timeutil.TimeStampNow()
		if err := slithub_scim_model.Update(ctx, m, "deprovisioned_unix", "prior_prohibit_login", "prior_is_active"); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserDeprovision, audit.ScopeFromUser(u),
			map[string]any{"active": true, "prohibit_login": blocked},
			map[string]any{
				"active": false, "prohibit_login": true, "scim_prior_prohibit_login": m.PriorProhibitLogin,
				"orgs_removed": removed, "collaborations_removed": repos, "kept_orgs": kept,
			})
	})
}

// Reinstate unblocks a deprovisioned SCIM user, the same account (017 #3, D12); an active user is a no-op.
func Reinstate(ctx context.Context, doer *user_model.User, id int64) error {
	if err := mayProvision(doer); err != nil {
		return err
	}
	var refused *user_model.User
	err := db.WithTx(ctx, func(ctx context.Context) error {
		u, m, err := loadLocked(ctx, id)
		if err != nil {
			return err
		}
		if m.DeprovisionedUnix == 0 {
			return nil
		}
		if err := mayManage(u); err != nil {
			refused = u
			return err
		}
		u.IsActive = m.PriorIsActive // an administrator's earlier deactivation stays (X11-32)
		if u.ProhibitLogin, err = adminflag.BlockAfterReinstate(ctx, u, m.PriorProhibitLogin); err != nil {
			return err
		}
		if err := user_model.UpdateUserCols(ctx, u, "is_active", "prohibit_login"); err != nil {
			return err
		}
		m.DeprovisionedUnix = 0
		if err := slithub_scim_model.Update(ctx, m, "deprovisioned_unix"); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserReinstate, audit.ScopeFromUser(u), map[string]any{"active": false},
			map[string]any{"active": true, "is_active": u.IsActive, "prohibit_login": u.ProhibitLogin})
	})
	if refused != nil { // after the rollback, so the record stays
		reject(ctx, doer, refused, "reinstate")
	}
	return err
}
