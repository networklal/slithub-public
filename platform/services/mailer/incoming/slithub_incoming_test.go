package incoming // slithub: BR-ADMIN-08-020 (A-47: processEnvelope is unexported)

import (
	"bufio"
	"context"
	crypto_hmac "crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/process"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	incoming_payload "gitea.dev/services/mailer/incoming/payload"
	"gitea.dev/services/mailer/token"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// forgeToken builds a token as token.CreateToken does, with a chosen user, secret and expiry.
func forgeToken(t *testing.T, userID int64, rands string, expires time.Time, data []byte) string {
	payload, err := util.PackData(expires.Unix(), token.ReplyHandlerType, data)
	require.NoError(t, err)
	mac := crypto_hmac.New(sha256.New, []byte(rands))
	mac.Write(payload)
	packed, err := util.PackData(userID, mac.Sum(nil)[:10], payload)
	require.NoError(t, err)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append([]byte{1}, packed...))
}

func replyMail(tok, header string) *strings.Reader {
	return strings.NewReader("From: a@example.com\r\nTo: incoming+" + tok + "@localhost\r\nSubject: s\r\n" + header +
		"Content-Type: text/plain\r\n\r\nreply by mail\r\n")
}

func replyFixture(t *testing.T) (issue *issues_model.Issue, user *user_model.User, data []byte, comments func() int) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.IncomingEmail.ReplyToAddress, "incoming+%{token}@localhost"))
	issue = unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	user = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	data, err := incoming_payload.CreateReferencePayload(issue)
	require.NoError(t, err)
	return issue, user, data, func() int { return unittest.GetCount(t, &issues_model.Comment{IssueID: issue.ID}) }
}

func TestProcessEnvelopeHandledOnlyOnSuccess(t *testing.T) {
	_, user, data, comments := replyFixture(t)
	later := time.Now().Add(time.Hour)
	valid := forgeToken(t, user.ID, user.Rands, later, data)
	before := comments()

	for name, mail := range map[string]*strings.Reader{
		"automatic reply": replyMail(valid, "Auto-Submitted: auto-replied\r\n"),
		"no token":        strings.NewReader("From: a@example.com\r\nTo: b@example.com\r\n\r\nhi\r\n"),
		"malformed token": replyMail("x", ""),
		"unknown user":    replyMail(forgeToken(t, 999999, user.Rands, later, data), ""),
		"wrong HMAC":      replyMail(forgeToken(t, user.ID, user.Rands+"x", later, data), ""),
		"expired":         replyMail(forgeToken(t, user.ID, user.Rands, time.Now().Add(-time.Hour), data), ""),
	} {
		handled, err := processEnvelope(t.Context(), mail, nil)
		assert.NoError(t, err, name)
		assert.False(t, handled, name)
		assert.Equal(t, before, comments(), name)
	}

	handled, err := processEnvelope(t.Context(), replyMail(valid, ""), nil)
	require.NoError(t, err)
	assert.True(t, handled)
	assert.Equal(t, before+1, comments())
}

func TestProcessEnvelopeSameForIMAPAndSMTP(t *testing.T) {
	issue, user, data, comments := replyFixture(t)
	tok, err := token.CreateToken(token.ReplyHandlerType, user, data)
	require.NoError(t, err)
	before := comments()

	var contents []string
	for _, want := range [][]string{nil, {tok}} { // IMAP, then SMTP
		handled, err := processEnvelope(t.Context(), replyMail(tok, ""), want)
		require.NoError(t, err)
		assert.True(t, handled)
		c := unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{IssueID: issue.ID, PosterID: user.ID}, unittest.OrderBy("id DESC"))
		contents = append(contents, c.Content)
	}
	assert.Equal(t, before+2, comments())
	assert.Contains(t, contents[0], "reply by mail")
	assert.Equal(t, contents[0], contents[1])

	handled, err := processEnvelope(t.Context(), replyMail(tok, ""), []string{tok + "A"})
	require.NoError(t, err)
	assert.False(t, handled)
	assert.Equal(t, before+2, comments())
}

func TestProcessEnvelopeLogsNoToken(t *testing.T) {
	_, user, data, _ := replyFixture(t)
	later := time.Now().Add(time.Hour)
	tokens := []string{
		"s51malformedtoken!",
		forgeToken(t, user.ID, user.Rands+"x", later, data),
		forgeToken(t, user.ID, user.Rands, time.Now().Add(-time.Hour), data),
		forgeToken(t, user.ID, user.Rands, later, data),
	}
	markers := append([]string{strings.ToUpper(tokens[0]), "reply by mail"}, tokens...)

	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Mode.Level = log.TRACE
	_, resync := test.NewLogChecker(log.DEFAULT) // adding a writer makes the logger take the new level
	defer resync()
	lc.Filter(markers...).StopMark("s51 end of check")

	for _, tok := range tokens {
		_, err := processEnvelope(t.Context(), replyMail(tok, ""), nil)
		assert.True(t, err == nil, "processEnvelope failed") // the error text is not printed
	}
	log.Info("s51 end of check")

	found, stopped := lc.Check(5 * time.Second)
	assert.True(t, stopped)
	for i, ok := range found {
		assert.False(t, ok, "marker %d was logged", i) // by position, never the value
	}
}

// seenAndAbsent watches every level: each line of seen must be logged, no marker may be. Markers are named by position.
func seenAndAbsent(t *testing.T, seen, markers []string) func() {
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	t.Cleanup(cleanup)
	lc.Mode.Level = log.TRACE
	_, resync := test.NewLogChecker(log.DEFAULT) // adding a writer makes the logger take the new level
	t.Cleanup(resync)
	lc.Filter(append(append([]string{}, seen...), markers...)...).StopMark("s51 end of check")
	return func() {
		log.Info("s51 end of check")
		found, stopped := lc.Check(5 * time.Second)
		assert.True(t, stopped)
		for i, ok := range found {
			if i < len(seen) {
				assert.True(t, ok, "expected log line %d is missing", i)
			} else {
				assert.False(t, ok, "marker %d was logged", i-len(seen))
			}
		}
	}
}

func TestInvalidTokenLogIsFixed(t *testing.T) {
	_, user, data, _ := replyFixture(t)
	expired := forgeToken(t, user.ID, user.Rands, time.Now().Add(-time.Hour), data)
	check := seenAndAbsent(t, []string{"Invalid incoming email token"},
		[]string{"Invalid incoming email token:", "illegal base32", "verification failed", "token expired", "999999"})

	for _, tok := range []string{"s51bad!", expired, forgeToken(t, 999999, user.Rands, time.Now().Add(time.Hour), data)} {
		_, err := processEnvelope(t.Context(), replyMail(tok, ""), nil)
		assert.True(t, err == nil, "processEnvelope failed")
	}
	check()
}

func TestRejectedAttachmentNameNotLogged(t *testing.T) {
	_, user, data, _ := replyFixture(t)
	tok, err := token.CreateToken(token.ReplyHandlerType, user, data)
	require.NoError(t, err)
	defer test.MockVariableValue(&setting.Attachment.Enabled, true)()
	mail := func(name string) *strings.Reader {
		return strings.NewReader("From: a@example.com\r\nTo: incoming+" + tok + "@localhost\r\nSubject: s\r\n" +
			"Content-Type: multipart/mixed; boundary=b\r\n\r\n" +
			"--b\r\nContent-Type: text/plain\r\n\r\nreply by mail\r\n" +
			"--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=" + name + "\r\n\r\nx\r\n--b--\r\n")
	}
	check := seenAndAbsent(t,
		[]string{"Skipping disallowed attachment type", "Skipping attachment exceeding size limit"},
		[]string{"s51forbidden", "s51oversize", tok})

	restore := test.MockVariableValue(&setting.Attachment.AllowedTypes, ".pdf")
	handled, err := processEnvelope(t.Context(), mail("s51forbidden.txt"), nil)
	restore()
	assert.True(t, err == nil && handled, "the reply with a disallowed attachment was not handled")

	defer test.MockVariableValue(&setting.Attachment.AllowedTypes, "")()
	defer test.MockVariableValue(&setting.Attachment.MaxSize, 0)()
	handled, err = processEnvelope(t.Context(), mail("s51oversize.txt"), nil)
	assert.True(t, err == nil && handled, "the reply with an oversize attachment was not handled")

	check()
}

func TestInitStartsListenerNotIMAP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	defer test.MockVariableValue(&setting.IncomingEmail.Enabled, true)()
	defer test.MockVariableValue(&setting.IncomingEmail.SlithubSMTPEnabled, true)()
	defer test.MockVariableValue(&setting.IncomingEmail.SlithubSMTPPort, port)()
	defer test.MockVariableValue(&setting.IncomingEmail.ReplyToAddress, "incoming+%{token}@localhost")()
	defer test.MockVariableValue(&setting.AppDomain, "localhost")()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.NoError(t, Init(ctx))

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	greeting, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "220 localhost ESMTP slithub\r\n", greeting)

	processes, _ := process.GetManager().Processes(true, false)
	names := make([]string, 0, len(processes))
	for _, p := range processes {
		names = append(names, p.Description)
	}
	assert.Contains(t, names, "Inbound SMTP")
	assert.NotContains(t, names, "Incoming Email")
}
