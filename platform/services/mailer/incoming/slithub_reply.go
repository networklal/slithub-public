package incoming // slithub: BR-ADMIN-08-020, BR-IAM-03-007 (contract S51 D10, D14)

import (
	"context"
	"errors"
	"io"
	net_mail "net/mail"

	auth_model "gitea.dev/models/auth"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	slithub_limit "gitea.dev/modules/slithub/limit" // slithub: BR-COLLAB-02-001
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer/token"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
	slithub_userclass_readonly "gitea.dev/services/slithub/userclass/readonly"
)

// maxMIMEParts bounds the parts of a message read over SMTP, nested containers included, so also the depth (A-50).
// It must stay above 0: 0 or less switches the guard of the parser off.
const maxMIMEParts = 100

// errUnreadable marks a message the parser refused; nothing of such a message is used.
var errUnreadable = errors.New("could not read envelope")

// deliverReply takes one message of the SMTP listener. It parses nothing unless a recipient holds a valid reply
// token, and handles the message at most once. An error asks the sender to try again (451); everything that will
// not get better, and everything that would tell a sender about a token, is nil.
func deliverReply(ctx context.Context, rcpts []string, r io.Reader) error {
	valid := make([]string, 0, len(rcpts)) // not nil: an empty list matches no header token
	for _, rcpt := range rcpts {
		t := searchTokenInAddresses([]*net_mail.Address{{Address: rcpt}})
		if t == "" {
			continue
		}
		if _, _, _, err := token.DecodeToken(ctx, t); err == nil {
			valid = append(valid, t)
		}
	}
	if len(valid) == 0 {
		log.Info("Invalid incoming email token")
		return nil
	}

	_, err := processEnvelope(ctx, r, valid)
	switch {
	case errors.Is(err, errUnreadable):
		log.Info("Incoming email could not be read")
		return nil
	case errors.Is(err, util.ErrNotExist), errors.Is(err, util.ErrPermissionDenied), errors.Is(err, util.ErrInvalidArgument):
		return nil
	}
	// a lasting refusal is dropped, else the sender retries for ever (A-414 item 8); a rate refusal still gives 451
	if refusal, ok := slithub_limit.AsRefusal(err); ok && refusal.RetryAfterSeconds() == "" { // slithub: BR-COLLAB-02-001
		log.Info("Incoming email reply refused") // slithub: BR-COLLAB-02-001
		return nil                               // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	return err
}

// effectiveDoer takes the site administrator right from an administrator with the mode on (BR-IAM-06-018). Mail has
// no session and no token scope, so nothing unlocks it. A read error takes the right too.
func effectiveDoer(ctx context.Context, u *user_model.User) *user_model.User {
	if !u.IsAdmin {
		return u
	}
	on, err := slithub_adminmode_model.ModeEnabled(ctx, u.ID)
	if err != nil {
		log.Error("adminmode: reading the mode of user %d failed, locking: %v", u.ID, err)
	} else if !on {
		return u
	}
	c := *u
	c.IsAdmin = false
	return &c
}

// codeReplyRefused is the pulls gate of the web code comment route. It covers only a reply to a code comment.
func codeReplyRefused(ref any, issue *issues_model.Issue) bool {
	c, ok := ref.(*issues_model.Comment)
	return ok && c.Type == issues_model.CommentTypeCode && (!issue.IsPull || !issue.Repo.CanEnablePulls())
}

// replyRefused applies the gates of the web comment routes that the repository permission does not hold: a forced
// password change, the repository state (archived, being created, broken, pending deletion), the two-factor rule of
// the instance, SSO with the IP allow lists, and the read-only auditor class. An error refuses.
// No client address is set: a mail server's address says nothing about the user (D15).
func replyRefused(ctx context.Context, repo *repo_model.Repository, doer *user_model.User) bool {
	if doer.MustChangePassword && !doer.IsTypeBot() {
		return true
	}
	if repo.IsArchived || repo.IsBeingCreated() || repo.IsBroken() {
		return true
	}
	if pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID); err != nil || pending {
		return true
	}
	if doer.IsIndividual() && slithub_signin_model.TwoFactorEnforced(ctx, doer) {
		if has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, doer.ID); err != nil || !has {
			return true
		}
	}
	return slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Doer: doer, OwnerID: repo.OwnerID}) != nil ||
		slithub_userclass_readonly.ReadOnlyByClass(ctx, repo, doer)
}
