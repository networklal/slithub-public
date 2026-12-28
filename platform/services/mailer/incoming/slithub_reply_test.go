package incoming // slithub: BR-IAM-03-007 (contract S51 D10, D14)

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	incoming_payload "gitea.dev/services/mailer/incoming/payload"
	"gitea.dev/services/mailer/token"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fixtures: org3 owns the private repo3 with issue 6 and pull 12; user 2 is a member of org3.
const (
	orgID    = 3
	orgIssue = 6
	orgPull  = 12
)

func mailSetup(t *testing.T) *user_model.User {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.IncomingEmail.ReplyToAddress, "incoming+%{token}@localhost"))
	t.Cleanup(test.MockVariableValue(&setting.Attachment.Enabled, true))
	t.Cleanup(test.MockVariableValue(&setting.Attachment.AllowedTypes, ""))
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
}

func refPayload(t *testing.T, ref any) []byte {
	data, err := incoming_payload.CreateReferencePayload(ref)
	require.NoError(t, err)
	return data
}

func issueRef(t *testing.T, id int64) []byte {
	return refPayload(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: id}))
}

func replyToken(t *testing.T, u *user_model.User, data []byte) string {
	tok, err := token.CreateToken(token.ReplyHandlerType, u, data)
	require.NoError(t, err)
	return tok
}

func rcptOf(tok string) string { return "incoming+" + tok + "@localhost" }

func attachedMail(tok string) string {
	return "From: a@example.com\r\nTo: " + rcptOf(tok) + "\r\nSubject: s\r\n" +
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nreply by mail\r\n" +
		"--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=s51.txt\r\n\r\nx\r\n--b--\r\n"
}

// counts are the comments of an issue and the attachments of a user.
func counts(t *testing.T, issueID, userID int64) [2]int {
	return [2]int{
		unittest.GetCount(t, &issues_model.Comment{IssueID: issueID}),
		unittest.GetCount(t, &repo_model.Attachment{UploaderID: userID}),
	}
}

// threeWays sends one reply with an attachment through the handler, the IMAP form and the SMTP delivery, and
// checks that each way writes wrote comments and attachments.
func threeWays(t *testing.T, u *user_model.User, issueID int64, data []byte, wrote int) {
	t.Helper()
	tok := replyToken(t, u, data)
	content := &MailContent{Content: "reply by mail", Attachments: []*Attachment{{Name: "s51.txt", Content: []byte("x")}}}
	for name, send := range map[string]func() error{
		"handler": func() error { return handlers[token.ReplyHandlerType].Handle(t.Context(), content, u, data) },
		"IMAP": func() error {
			handled, err := processEnvelope(t.Context(), strings.NewReader(attachedMail(tok)), nil)
			assert.True(t, handled, "a refused IMAP reply counts as handled")
			return err
		},
		"SMTP": func() error {
			return deliverReply(t.Context(), []string{rcptOf(tok)}, strings.NewReader(attachedMail(tok)))
		},
	} {
		before := counts(t, issueID, u.ID)
		require.NoError(t, send(), name)
		assert.Equal(t, [2]int{before[0] + wrote, before[1] + wrote}, counts(t, issueID, u.ID), name)
	}
}

// enforceSSO makes org3 require single sign-on and returns a maker of SAML sources owned by an organisation (0 the
// instance).
func enforceSSO(t *testing.T, userID int64) func(name string, owner int64) int64 {
	ctx := t.Context()
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, orgID, 1))
	slithub_ssoenforce_model.ResetCache()
	var sources []int64
	t.Cleanup(func() {
		bg := context.Background()
		_ = slithub_ssoenforce_model.DeleteEnforcement(bg, orgID)
		for _, id := range sources {
			_ = slithub_ssoenforce_model.DeleteSession(bg, userID, id)
			_, _ = db.GetEngine(bg).Exec("DELETE FROM login_source WHERE id = ?", id)
		}
		slithub_ssoenforce_model.ResetCache()
	})
	return func(name string, owner int64) int64 {
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
			auth_model.SAML, name, true, false, fmt.Sprintf(`{"OrgID":%d}`, owner))
		require.NoError(t, err)
		var id int64
		_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
		require.NoError(t, err)
		sources = append(sources, id)
		return id
	}
}

func codeCommentRef(t *testing.T, u *user_model.User) []byte {
	c := &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: orgPull, PosterID: u.ID, Line: 1, TreePath: "README.md"}
	require.NoError(t, db.Insert(t.Context(), c))
	return refPayload(t, c)
}

func TestReplyRefusedWithoutSSOSession(t *testing.T) {
	u := mailSetup(t)
	enforceSSO(t, u.ID)
	threeWays(t, u, orgIssue, issueRef(t, orgIssue), 0)
}

func TestReplyCodeCommentRefused(t *testing.T) {
	u := mailSetup(t)
	enforceSSO(t, u.ID)
	check := seenAndAbsent(t, []string{"Incoming email reply refused"}, nil)
	threeWays(t, u, orgPull, codeCommentRef(t, u), 0)
	check()
}

func TestReplyAllowedWithSSOSession(t *testing.T) {
	u := mailSetup(t)
	source := enforceSSO(t, u.ID)
	inst, other := source("s51-inst", 0), source("s51-other", 17)
	data := issueRef(t, orgIssue)
	now := time.Now().Unix()

	require.NoError(t, slithub_ssoenforce_model.UpsertSession(t.Context(), u.ID, inst, now+600))
	threeWays(t, u, orgIssue, data, 1)

	require.NoError(t, slithub_ssoenforce_model.UpsertSession(t.Context(), u.ID, inst, now-1))
	threeWays(t, u, orgIssue, data, 0)

	require.NoError(t, slithub_ssoenforce_model.UpsertSession(t.Context(), u.ID, other, now+600))
	threeWays(t, u, orgIssue, data, 0)
}

func TestReplyRefusedForAuditorAndWithoutSecondFactor(t *testing.T) {
	two := mailSetup(t)
	ctx := t.Context()

	// user 5 has no access of their own to the private repository 2 of user 2
	aud := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, aud.ID, true))
	t.Cleanup(func() { _, _ = slithub_userclass_model.DeleteRow(context.Background(), aud.ID) })
	check := seenAndAbsent(t, []string{"Incoming email reply refused"}, nil)
	threeWays(t, aud, 4, issueRef(t, 4), 0)
	check()
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 2, UserID: aud.ID, Mode: perm_model.AccessModeWrite}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: 2, UserID: aud.ID, Mode: perm_model.AccessModeWrite}))
	threeWays(t, aud, 4, issueRef(t, 4), 1)

	t.Cleanup(func() {
		registry.Replace(nil)
		_, _ = db.GetEngine(context.Background()).Exec("DELETE FROM slithub_twofactor_grace WHERE user_id = ?", two.ID)
		_, _ = db.GetEngine(context.Background()).Where("uid = ?", two.ID).Delete(new(auth_model.TwoFactor))
	})
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	check = seenAndAbsent(t, []string{"Incoming email reply refused"}, nil)
	threeWays(t, two, 1, issueRef(t, 1), 0)
	check()
	require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: two.ID}))
	threeWays(t, two, 1, issueRef(t, 1), 1)
}

func TestUnsubscribeWithoutSSOSession(t *testing.T) {
	u := mailSetup(t)
	enforceSSO(t, u.ID)
	require.NoError(t, issues_model.CreateOrUpdateIssueWatch(t.Context(), u.ID, orgIssue, true))
	require.NoError(t, handlers[token.UnsubscribeHandlerType].Handle(t.Context(), nil, u, issueRef(t, orgIssue)))
	w := unittest.AssertExistsAndLoadBean(t, &issues_model.IssueWatch{UserID: u.ID, IssueID: orgIssue})
	assert.False(t, w.IsWatching)
}

type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads++
	return c.r.Read(p)
}

func TestNoParseWithoutValidRecipient(t *testing.T) {
	u := mailSetup(t)
	tok := replyToken(t, u, issueRef(t, 1))
	mail := attachedMail(tok)

	r := &countingReader{r: strings.NewReader(mail)}
	require.NoError(t, deliverReply(t.Context(), []string{rcptOf("x"), "b@example.com"}, r))
	assert.Zero(t, r.reads)

	r = &countingReader{r: strings.NewReader(mail)}
	require.NoError(t, deliverReply(t.Context(), []string{rcptOf(tok)}, r))
	assert.Positive(t, r.reads)
}

func plainMail(tok string) *strings.Reader {
	return replyMail(tok, "")
}

func TestOneHandlePerMessage(t *testing.T) {
	u := mailSetup(t)
	first, second := replyToken(t, u, issueRef(t, 1)), replyToken(t, u, issueRef(t, 5))
	before1, before5 := counts(t, 1, u.ID)[0], counts(t, 5, u.ID)[0]

	require.NoError(t, deliverReply(t.Context(), []string{rcptOf(first), rcptOf(strings.ToLower(first))}, plainMail(first)))
	assert.Equal(t, before1+1, counts(t, 1, u.ID)[0], "two spellings of one token")

	require.NoError(t, deliverReply(t.Context(), []string{rcptOf(second), rcptOf(first)}, plainMail(first)))
	assert.Equal(t, before1+2, counts(t, 1, u.ID)[0], "the header token decides")
	assert.Equal(t, before5, counts(t, 5, u.ID)[0])
}

func TestHeaderTokenCase(t *testing.T) {
	u := mailSetup(t)
	tok := replyToken(t, u, issueRef(t, 1))
	before := counts(t, 1, u.ID)[0]

	require.NoError(t, deliverReply(t.Context(), []string{rcptOf(strings.ToUpper(tok))}, plainMail(strings.ToLower(tok))))
	assert.Equal(t, before+1, counts(t, 1, u.ID)[0])

	handled, err := processEnvelope(t.Context(), plainMail(tok), []string{})
	require.NoError(t, err)
	assert.False(t, handled)
	assert.Equal(t, before+1, counts(t, 1, u.ID)[0])
}

// partsMail has n MIME parts below the root; the first is the text of the reply.
func partsMail(tok string, n int) string {
	return "From: a@example.com\r\nTo: " + rcptOf(tok) + "\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nreply by mail\r\n" +
		strings.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nmore\r\n", n-1) + "--b--\r\n"
}

// nestedMail has depth multipart containers inside one another below the root.
func nestedMail(tok string, depth int) string {
	var b strings.Builder
	b.WriteString("From: a@example.com\r\nTo: " + rcptOf(tok) + "\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=b000\r\n\r\n")
	for i := range depth {
		fmt.Fprintf(&b, "--b%03d\r\nContent-Type: multipart/mixed; boundary=b%03d\r\n\r\n", i, i+1)
	}
	fmt.Fprintf(&b, "--b%03d\r\nContent-Type: text/plain\r\n\r\nreply by mail\r\n", depth)
	for i := depth; i >= 0; i-- {
		fmt.Fprintf(&b, "--b%03d--\r\n", i)
	}
	return b.String()
}

func TestPartLimit(t *testing.T) {
	u := mailSetup(t)
	t.Cleanup(test.MockVariableValue(&setting.Attachment.Enabled, false))
	tok := replyToken(t, u, issueRef(t, 1))
	before := counts(t, 1, u.ID)[0]
	check := seenAndAbsent(t, []string{"Incoming email could not be read"}, nil)

	for _, mail := range []string{partsMail(tok, maxMIMEParts+1), nestedMail(tok, maxMIMEParts+10)} {
		require.NoError(t, deliverReply(t.Context(), []string{rcptOf(tok)}, strings.NewReader(mail)))
		assert.Equal(t, before, counts(t, 1, u.ID)[0])
	}
	require.NoError(t, deliverReply(t.Context(), []string{rcptOf(tok)}, strings.NewReader(partsMail(tok, maxMIMEParts))))
	assert.Equal(t, before+1, counts(t, 1, u.ID)[0])

	handled, err := processEnvelope(t.Context(), strings.NewReader(partsMail(tok, maxMIMEParts+1)), nil)
	require.NoError(t, err)
	assert.True(t, handled, "IMAP keeps the default parser")
	assert.Equal(t, before+2, counts(t, 1, u.ID)[0])
	check()
}

type failingHandler struct{ err error }

func (h failingHandler) Handle(context.Context, *MailContent, *user_model.User, []byte) error {
	return h.err
}

const unreadableHeader = "Content-Type: multipart/mixed\r\n\r\n" // no boundary

func unreadableMail(tok string) *strings.Reader {
	return strings.NewReader("From: a@example.com\r\nTo: " + rcptOf(tok) + "\r\nSubject: s\r\n" + unreadableHeader + "x\r\n")
}

func TestPermanentErrorIsDropped(t *testing.T) {
	u := mailSetup(t)
	ctx := t.Context()
	send := func(user *user_model.User, data []byte) error {
		tok := replyToken(t, user, data)
		return deliverReply(ctx, []string{rcptOf(tok)}, plainMail(tok))
	}

	assert.NoError(t, send(u, refPayload(t, &issues_model.Issue{ID: 999999})), "deleted issue")

	// user 5 is blocked by the owner of repository 1
	blocked := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, db.Insert(ctx, &user_model.Blocking{BlockerID: u.ID, BlockeeID: blocked.ID}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("blocker_id = ? AND blockee_id = ?", u.ID, blocked.ID).Delete(new(user_model.Blocking))
	})
	before := counts(t, 1, blocked.ID)
	assert.NoError(t, send(blocked, issueRef(t, 1)), "blocked user")
	assert.Equal(t, before[0], counts(t, 1, blocked.ID)[0])

	tok := replyToken(t, u, issueRef(t, 1))
	assert.NoError(t, deliverReply(ctx, []string{rcptOf(tok)}, unreadableMail(tok)), "unreadable message")

	t.Run("lasting refusal", testLastingRefusal) // slithub: BR-COLLAB-02-001

	orig := handlers[token.ReplyHandlerType]
	t.Cleanup(func() { handlers[token.ReplyHandlerType] = orig })
	for _, permanent := range []error{util.ErrNotExist, util.ErrPermissionDenied, util.ErrInvalidArgument} {
		handlers[token.ReplyHandlerType] = failingHandler{fmt.Errorf("wrapped: %w", permanent)}
		assert.NoError(t, send(u, issueRef(t, 1)), permanent.Error())
	}
	temporary := errors.New("database is down")
	handlers[token.ReplyHandlerType] = failingHandler{temporary}
	assert.ErrorIs(t, send(u, issueRef(t, 1)), temporary)
}

func testLastingRefusal(t *testing.T) { // slithub: BR-COLLAB-02-001
	u := mailSetup(t)
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	send := func(data []byte) error {
		tok := replyToken(t, u, data)
		return deliverReply(ctx, []string{rcptOf(tok)}, plainMail(tok))
	}

	// a code thread older than the reply window, on pull 2 of repository 1
	review := &issues_model.Review{IssueID: 2, ReviewerID: u.ID, Type: issues_model.ReviewTypeComment}
	require.NoError(t, db.Insert(ctx, review))
	code := &issues_model.Comment{Type: issues_model.CommentTypeCode, PosterID: u.ID, IssueID: 2, ReviewID: review.ID, TreePath: "README.md", Line: 1, CreatedUnix: 1}
	_, err := db.GetEngine(ctx).NoAutoTime().Insert(code)
	require.NoError(t, err)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyCommentReplyWindow, Value: int64(1)}})
	before := counts(t, 2, u.ID)
	assert.NoError(t, send(refPayload(t, code)), "closed thread")
	assert.Equal(t, before[0], counts(t, 2, u.ID)[0])

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyCommentMaxPerObject, Value: int64(1)}})
	before = counts(t, 1, u.ID)
	assert.NoError(t, send(issueRef(t, 1)), "comment limit")
	assert.Equal(t, before[0], counts(t, 1, u.ID)[0])

	orig := handlers[token.ReplyHandlerType]
	t.Cleanup(func() { handlers[token.ReplyHandlerType] = orig })
	rate := &rateRefusal{}
	handlers[token.ReplyHandlerType] = failingHandler{rate}
	assert.ErrorIs(t, send(issueRef(t, 1)), rate)
}

type rateRefusal struct{} // slithub: BR-COLLAB-02-001

func (*rateRefusal) Error() string             { return "too many requests" } // slithub: BR-COLLAB-02-001
func (*rateRefusal) RefusalStatus() int        { return 429 }                 // slithub: BR-COLLAB-02-001
func (*rateRefusal) RetryAfterSeconds() string { return "7" }                 // slithub: BR-COLLAB-02-001

func TestRefusedReplyLogsNoMailData(t *testing.T) {
	u := mailSetup(t)
	enforceSSO(t, u.ID)
	tok := replyToken(t, u, issueRef(t, orgIssue))
	mail := func(extra string) *strings.Reader {
		return strings.NewReader("From: s51sender@example.com\r\nTo: " + rcptOf(tok) + "\r\nSubject: s51subject\r\n" + extra)
	}
	parts := "Content-Type: multipart/mixed; boundary=b\r\n\r\n" +
		strings.Repeat("--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=s51file.txt\r\n\r\ns51body\r\n", maxMIMEParts+1) +
		"--b--\r\n"
	check := seenAndAbsent(t, []string{"Incoming email reply refused", "Incoming email could not be read"},
		[]string{tok, strings.ToLower(tok), "s51sender", "s51subject", "s51body", "s51file"})

	for _, m := range []*strings.Reader{
		mail("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\ns51body\r\n" +
			"--b\r\nContent-Disposition: attachment; filename=s51file.txt\r\n\r\ns51body\r\n--b--\r\n"),
		mail(unreadableHeader + "s51body\r\n"),
		mail(parts),
	} {
		err := deliverReply(t.Context(), []string{rcptOf(tok)}, m)
		assert.True(t, err == nil, "deliverReply failed") // the error text is not printed
	}
	check()
}

const refusedLine = "Incoming email reply refused"

// userSet writes one column of a user and returns the user as the database has it.
func userSet(t *testing.T, id int64, col string, value bool) *user_model.User {
	_, err := db.GetEngine(t.Context()).Table("user").Where("id = ?", id).Update(map[string]any{col: value})
	require.NoError(t, err)
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func repoSet(t *testing.T, id int64, col string, value any) {
	_, err := db.GetEngine(t.Context()).Table("repository").Where("id = ?", id).Update(map[string]any{col: value})
	require.NoError(t, err)
}

func lockIssue(t *testing.T, id int64) {
	_, err := db.GetEngine(t.Context()).Table("issue").Where("id = ?", id).Update(map[string]any{"is_locked": true})
	require.NoError(t, err)
}

// adminMode sets the administrator mode of uid; the table has no fixture, so the rows are removed in cleanup.
func adminMode(t *testing.T, uid int64, on bool) {
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), uid, on))
	t.Cleanup(func() { _, _ = slithub_adminmode_model.DeleteUserRows(context.Background(), uid) })
}

// refused is threeWays with no write and the fixed refusal line.
func refused(t *testing.T, u *user_model.User, issueID int64, data []byte) {
	t.Helper()
	check := seenAndAbsent(t, []string{refusedLine}, nil)
	threeWays(t, u, issueID, data, 0)
	check()
}

// dropped is threeWays with no write by the permission or the lock, so without the refusal line.
func dropped(t *testing.T, u *user_model.User, issueID int64, data []byte) {
	t.Helper()
	check := seenAndAbsent(t, nil, []string{refusedLine})
	threeWays(t, u, issueID, data, 0)
	check()
}

func TestReplyAdminModeOn(t *testing.T) {
	member := mailSetup(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.True(t, admin.IsAdmin)
	adminMode(t, admin.ID, true)
	require.NoError(t, db.Insert(t.Context(), &slithub_adminmode_model.AdminSession{UserID: admin.ID, SessionID: 515151, StartedUnix: time.Now().Unix()}))

	dropped(t, admin, orgIssue, issueRef(t, orgIssue))
	threeWays(t, admin, 1, issueRef(t, 1), 1)
	lockIssue(t, 1)
	dropped(t, admin, 1, issueRef(t, 1))
	assert.True(t, admin.IsAdmin, "the value of the caller must not change")

	member = userSet(t, member.ID, "is_admin", true)
	adminMode(t, member.ID, true)
	data := issueRef(t, orgIssue)
	threeWays(t, member, orgIssue, data, 1)
	source := enforceSSO(t, member.ID)
	refused(t, member, orgIssue, data)
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(t.Context(), member.ID, source("s51-inst", 0), time.Now().Unix()+600))
	threeWays(t, member, orgIssue, data, 1)
	assert.True(t, member.IsAdmin, "the value of the caller must not change")
}

func TestReplyAdminModeReadError(t *testing.T) {
	mailSetup(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	data := issueRef(t, orgIssue)
	threeWays(t, admin, orgIssue, data, 1)

	_, err := db.GetEngine(t.Context()).Exec("ALTER TABLE slithub_admin_mode RENAME TO slithub_admin_mode_s51")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE slithub_admin_mode_s51 RENAME TO slithub_admin_mode")
		assert.NoError(t, err)
	})
	check := seenAndAbsent(t, []string{"adminmode: reading the mode of user 1 failed, locking:"}, nil)
	threeWays(t, admin, orgIssue, data, 0)
	check()
}

func TestReplyAdminModeOff(t *testing.T) {
	member := mailSetup(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	adminMode(t, admin.ID, false)
	threeWays(t, admin, orgIssue, issueRef(t, orgIssue), 1)
	lockIssue(t, 1)
	threeWays(t, admin, 1, issueRef(t, 1), 1)

	member = userSet(t, member.ID, "is_admin", true)
	adminMode(t, member.ID, false)
	enforceSSO(t, member.ID)
	threeWays(t, member, orgIssue, issueRef(t, orgIssue), 1)
}

func TestReplyMemberAndNonMember(t *testing.T) {
	member := mailSetup(t)
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.False(t, other.IsAdmin)
	threeWays(t, member, orgIssue, issueRef(t, orgIssue), 1)
	dropped(t, other, orgIssue, issueRef(t, orgIssue))
}

func TestReplyRefusedByRepoState(t *testing.T) {
	u := mailSetup(t)
	const repoID = 3
	data := issueRef(t, orgIssue)

	for _, state := range []struct {
		col        string
		set, reset any
	}{
		{"is_archived", true, false},
		{"status", repo_model.RepositoryBeingMigrated, repo_model.RepositoryReady},
		{"status", repo_model.RepositoryBroken, repo_model.RepositoryReady},
	} {
		repoSet(t, repoID, state.col, state.set)
		refused(t, u, orgIssue, data)
		repoSet(t, repoID, state.col, state.reset)
		threeWays(t, u, orgIssue, data, 1)
	}

	now := timeutil.TimeStampNow()
	t.Cleanup(func() { _ = slithub_repodeletion_model.Delete(context.Background(), repoID) })
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: repoID, DeletedBy: u.ID, DeletedUnix: now, DueUnix: now + 3600}))
	refused(t, u, orgIssue, data)
	require.NoError(t, slithub_repodeletion_model.Delete(t.Context(), repoID))
	threeWays(t, u, orgIssue, data, 1)
}

func TestReplyRefusedMustChangePassword(t *testing.T) {
	u := mailSetup(t)
	data := issueRef(t, orgIssue)
	u = userSet(t, u.ID, "must_change_password", true)
	refused(t, u, orgIssue, data)
	u = userSet(t, u.ID, "must_change_password", false)
	threeWays(t, u, orgIssue, data, 1)
}

// The parent code comment carries its patch, so the reply takes commit and patch from it. It needs its review row and
// the repository directory of the fixture (repo1, pull request of issue 3).
func TestReplyCodeCommentNeedsWritablePull(t *testing.T) {
	u := mailSetup(t)
	unittest.PrepareTestEnv(t)
	const repoID, pullIssue, plainIssue = 1, 3, 1
	// a submitted review: a reply to a code comment loads the review of its parent
	review := &issues_model.Review{Type: issues_model.ReviewTypeComment, ReviewerID: u.ID, IssueID: pullIssue}
	require.NoError(t, db.Insert(t.Context(), review))
	codeRef := func(issueID int64) []byte {
		c := &issues_model.Comment{
			Type: issues_model.CommentTypeCode, IssueID: issueID, PosterID: u.ID, Line: 1, TreePath: "README.md",
			ReviewID: review.ID, CommitSHA: "985f0301dba5e7b34be866819cd15ad3d8f508ee", Patch: "@@ -1 +1 @@",
		}
		require.NoError(t, db.Insert(t.Context(), c))
		return refPayload(t, c)
	}
	onPull, onPlain := codeRef(pullIssue), codeRef(plainIssue)

	threeWays(t, u, pullIssue, onPull, 1)

	repoSet(t, repoID, "is_mirror", true)
	refused(t, u, pullIssue, onPull)
	threeWays(t, u, pullIssue, issueRef(t, pullIssue), 1) // not a code comment
	repoSet(t, repoID, "is_mirror", false)

	repoSet(t, repoID, "is_empty", true)
	refused(t, u, pullIssue, onPull)
	repoSet(t, repoID, "is_empty", false)

	refused(t, u, plainIssue, onPlain)
}

// TestMailReplyWithoutUserAddress (contract S51 D15, S47 cross-channel check): mail carries no address of the user, so
// an IP allow list in force refuses every reply, also from a site administrator. The gate's own line with an empty
// address shows that the list refuses and that nothing, such as the mail server's address, stands in for the user's.
func TestMailReplyWithoutUserAddress(t *testing.T) {
	member := mailSetup(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.False(t, member.IsAdmin)
	require.True(t, admin.IsAdmin)
	data := issueRef(t, orgIssue)
	inst := enforceSSO(t, member.ID)("s47-inst", 0)
	t.Cleanup(func() { _ = slithub_ssoenforce_model.DeleteSession(context.Background(), admin.ID, inst) })
	users := []*user_model.User{member, admin}
	for _, u := range users {
		require.NoError(t, slithub_ssoenforce_model.UpsertSession(t.Context(), u.ID, inst, time.Now().Unix()+600))
		threeWays(t, u, orgIssue, data, 1)
	}

	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", orgID).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: orgID, CIDR: "192.0.2.0/24", CreatedBy: admin.ID}))
	slithub_ipallow.ResetCache()
	for _, u := range users {
		check := seenAndAbsent(t, []string{refusedLine, fmt.Sprintf("slithub ipallow: refused owner=%d addr=-", orgID)}, nil)
		threeWays(t, u, orgIssue, data, 0)
		check()
	}
}
