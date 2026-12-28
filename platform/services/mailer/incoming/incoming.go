// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package incoming

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	net_mail "net/mail"
	"strings"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/process"
	"gitea.dev/modules/setting"
	"gitea.dev/services/mailer/token"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	"github.com/jhillyerd/enmime/v2"

	"gitea.dev/modules/slithub/registry"               // slithub: BR-ADMIN-08-020
	slithub_smtpin "gitea.dev/services/slithub/smtpin" // slithub: BR-ADMIN-08-020
	"io"                                               // slithub: BR-ADMIN-08-020
	"slices"                                           // slithub: BR-ADMIN-08-020
)

func Init(ctx context.Context) error {
	if !setting.IncomingEmail.Enabled {
		return nil
	}
	if setting.IncomingEmail.SlithubSMTPEnabled { // slithub: BR-ADMIN-08-020
		tokenOf := func(addr string) string { // slithub: BR-ADMIN-08-020
			return searchTokenInAddresses([]*net_mail.Address{{Address: addr}}) // slithub: BR-ADMIN-08-020
		} // slithub: BR-ADMIN-08-020
		cfg := slithub_smtpin.Config{ // slithub: BR-ADMIN-08-020
			Port:           setting.IncomingEmail.SlithubSMTPPort,           // slithub: BR-ADMIN-08-020
			Domain:         setting.AppDomain,                               // slithub: BR-ADMIN-08-020
			CertFile:       setting.IncomingEmail.SlithubSMTPCertFile,       // slithub: BR-ADMIN-08-020
			KeyFile:        setting.IncomingEmail.SlithubSMTPKeyFile,        // slithub: BR-ADMIN-08-020
			MaxMessageSize: int64(setting.IncomingEmail.MaximumMessageSize), // slithub: BR-ADMIN-08-020
			TokenOf:        tokenOf,                                         // slithub: BR-ADMIN-08-020
			RequireTLS: func() bool { // slithub: BR-ADMIN-08-020
				return registry.Bool(registry.KeyMailInboundRequireTLS, registry.Scope{Kind: registry.ScopeInstance}) // slithub: BR-ADMIN-08-020
			}, // slithub: BR-ADMIN-08-020
		} // slithub: BR-ADMIN-08-020
		return slithub_smtpin.Start(ctx, cfg, deliverReply) // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	go func() {
		ctx, _, finished := process.GetManager().AddTypedContext(ctx, "Incoming Email", process.SystemProcessType, true)
		defer finished()

		// This background job processes incoming emails. It uses the IMAP IDLE command to get notified about incoming emails.
		// The following loop restarts the processing logic after errors until ctx indicates to stop.

		for {
			select {
			case <-ctx.Done():
				return
			default:
				if err := processIncomingEmails(ctx); err != nil {
					log.Error("Error while processing incoming emails: %v", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.NewTimer(10 * time.Second).C:
				}
			}
		}
	}()

	return nil
}

// processIncomingEmails is the "main" method with the wait/process loop
func processIncomingEmails(ctx context.Context) error {
	server := fmt.Sprintf("%s:%d", setting.IncomingEmail.Host, setting.IncomingEmail.Port)

	var c *client.Client
	var err error
	if setting.IncomingEmail.UseTLS {
		c, err = client.DialTLS(server, &tls.Config{InsecureSkipVerify: setting.IncomingEmail.SkipTLSVerify})
	} else {
		c, err = client.Dial(server)
	}
	if err != nil {
		return fmt.Errorf("could not connect to server '%s': %w", server, err)
	}

	if err := c.Login(setting.IncomingEmail.Username, setting.IncomingEmail.Password); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	defer func() {
		if err := c.Logout(); err != nil {
			log.Error("Logout from incoming email server failed: %v", err)
		}
	}()

	if _, err := c.Select(setting.IncomingEmail.Mailbox, false); err != nil {
		return fmt.Errorf("selecting box '%s' failed: %w", setting.IncomingEmail.Mailbox, err)
	}

	// The following loop processes messages. If there are no messages available, IMAP IDLE is used to wait for new messages.
	// This process is repeated until an IMAP error occurs or ctx indicates to stop.

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if err := processMessages(ctx, c); err != nil {
				return fmt.Errorf("could not process messages: %w", err)
			}
			if err := waitForUpdates(ctx, c); err != nil {
				return fmt.Errorf("wait for updates failed: %w", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.NewTimer(time.Second).C:
			}
		}
	}
}

// waitForUpdates uses IMAP IDLE to wait for new emails
func waitForUpdates(ctx context.Context, c *client.Client) error {
	updates := make(chan client.Update, 1)

	c.Updates = updates
	defer func() {
		c.Updates = nil
	}()

	errs := make(chan error, 1)
	stop := make(chan struct{})
	go func() {
		errs <- c.Idle(stop, nil)
	}()

	stopped := false
	for {
		select {
		case update := <-updates:
			switch update.(type) {
			case *client.MailboxUpdate:
				if !stopped {
					close(stop)
					stopped = true
				}
			default:
			}
		case err := <-errs:
			if err != nil {
				return fmt.Errorf("imap idle failed: %w", err)
			}
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// processMessages searches unread mails and processes them.
func processMessages(ctx context.Context, c *client.Client) error {
	criteria := imap.NewSearchCriteria()
	criteria.WithoutFlags = []string{imap.SeenFlag}
	criteria.Smaller = setting.IncomingEmail.MaximumMessageSize
	ids, err := c.Search(criteria)
	if err != nil {
		return fmt.Errorf("imap search failed: %w", err)
	}

	if len(ids) == 0 {
		return nil
	}

	seqset := new(imap.SeqSet)
	seqset.AddNum(ids...)
	messages := make(chan *imap.Message, 10)

	section := &imap.BodySectionName{}

	errs := make(chan error, 1)
	go func() {
		errs <- c.Fetch(
			seqset,
			[]imap.FetchItem{section.FetchItem()},
			messages,
		)
	}()

	handledSet := new(imap.SeqSet)
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case msg, ok := <-messages:
			if !ok {
				if setting.IncomingEmail.DeleteHandledMessage && !handledSet.Empty() {
					if err := c.Store(
						handledSet,
						imap.FormatFlagsOp(imap.AddFlags, true),
						[]any{imap.DeletedFlag},
						nil,
					); err != nil {
						return fmt.Errorf("imap store failed: %w", err)
					}

					if err := c.Expunge(nil); err != nil {
						return fmt.Errorf("imap expunge failed: %w", err)
					}
				}
				return nil
			}

			err := func() error {
				r := msg.GetBody(section)
				if r == nil {
					return errors.New("could not get body from message")
				}

				handled, err := processEnvelope(ctx, r, nil) // slithub: BR-ADMIN-08-020
				if handled {                                 // slithub: BR-ADMIN-08-020
					handledSet.AddNum(msg.SeqNum) // slithub: BR-ADMIN-08-020
				} // slithub: BR-ADMIN-08-020
				return err // slithub: BR-ADMIN-08-020
			}()
			if err != nil {
				log.Error("Error while processing incoming email[%v]: %v", msg.Uid, err)
			}
		}
	}

	if err := <-errs; err != nil {
		return fmt.Errorf("imap fetch failed: %w", err)
	}

	return nil
}

// processEnvelope handles one message. handled is true after the handler succeeded. rcptTokens is nil on IMAP;     // slithub: BR-ADMIN-08-020
// on SMTP it holds the valid recipient tokens, and the header token must be one of them. A token that does not    // slithub: BR-ADMIN-08-020
// decode is (false, nil): the sender learns nothing about it.                                                    // slithub: BR-ADMIN-08-020
func processEnvelope(ctx context.Context, r io.Reader, rcptTokens []string) (handled bool, err error) { // slithub: BR-ADMIN-08-020
	read := enmime.ReadEnvelope // slithub: BR-ADMIN-08-020
	if rcptTokens != nil {      // slithub: BR-ADMIN-08-020
		read = enmime.NewParser(enmime.MaxMIMEParts(maxMIMEParts)).ReadEnvelope // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	env, err := read(r) // slithub: BR-ADMIN-08-020
	if err != nil {     // slithub: BR-ADMIN-08-020
		return false, fmt.Errorf("%w: %w", errUnreadable, err) // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	if isAutomaticReply(env) { // slithub: BR-ADMIN-08-020
		log.Debug("Skipping automatic email reply") // slithub: BR-ADMIN-08-020
		return false, nil                           // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	t := searchTokenInHeaders(env) // slithub: BR-ADMIN-08-020
	if t == "" {                   // slithub: BR-ADMIN-08-020
		log.Debug("Incoming email token not found in headers") // slithub: BR-ADMIN-08-020
		return false, nil                                      // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	if rcptTokens != nil && !slices.ContainsFunc(rcptTokens, func(w string) bool { return strings.EqualFold(w, t) }) { // slithub: BR-ADMIN-08-020
		return false, nil // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	handlerType, user, payload, err := token.DecodeToken(ctx, t) // slithub: BR-ADMIN-08-020
	if err != nil {                                              // slithub: BR-ADMIN-08-020
		log.Info("Invalid incoming email token") // slithub: BR-ADMIN-08-020
		return false, nil                        // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	handler, ok := handlers[handlerType] // slithub: BR-ADMIN-08-020
	if !ok {                             // slithub: BR-ADMIN-08-020
		return false, fmt.Errorf("unexpected handler type: %v", handlerType) // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	content := getContentFromMailReader(env)                            // slithub: BR-ADMIN-08-020
	if err := handler.Handle(ctx, content, user, payload); err != nil { // slithub: BR-ADMIN-08-020
		return false, fmt.Errorf("could not handle message: %w", err) // slithub: BR-ADMIN-08-020
	} // slithub: BR-ADMIN-08-020
	return true, nil // slithub: BR-ADMIN-08-020
} // slithub: BR-ADMIN-08-020

// isAutomaticReply tests if the headers indicate an automatic reply
func isAutomaticReply(env *enmime.Envelope) bool {
	autoSubmitted := env.GetHeader("Auto-Submitted")
	if autoSubmitted != "" && autoSubmitted != "no" {
		return true
	}
	autoReply := env.GetHeader("X-Autoreply")
	if autoReply == "yes" {
		return true
	}
	autoRespond := env.GetHeader("X-Autorespond")
	return autoRespond != ""
}

func extractToken(s, tokenPrefix, tokenSuffix string) string {
	if len(s) <= len(tokenPrefix)+len(tokenSuffix) {
		return ""
	}
	prefix, suffix := s[0:len(tokenPrefix)], s[len(s)-len(tokenSuffix):]
	if strings.EqualFold(prefix, tokenPrefix) && strings.EqualFold(suffix, tokenSuffix) {
		return s[len(tokenPrefix) : len(s)-len(tokenSuffix)]
	}
	return ""
}

// searchTokenInHeaders looks for the token in To, Delivered-To and References
func searchTokenInHeaders(env *enmime.Envelope) string {
	to, _ := env.AddressList("To")

	token := searchTokenInAddresses(to)
	if token != "" {
		return token
	}

	deliveredTo, _ := env.AddressList("Delivered-To")

	token = searchTokenInAddresses(deliveredTo)
	if token != "" {
		return token
	}

	references := env.GetHeader("References")
	for {
		begin := strings.IndexByte(references, '<')
		if begin == -1 {
			break
		}
		begin++

		end := strings.IndexByte(references, '>')
		if end == -1 || begin > end {
			break
		}
		t := extractToken(references[begin:end], "reply-", "@"+setting.AppDomain)
		if t != "" {
			return t
		}

		references = references[end+1:]
	}

	return ""
}

// searchTokenInAddresses looks for the token in an address
func searchTokenInAddresses(addresses []*net_mail.Address) string {
	tokenPrefix, tokenSuffix, _ := strings.Cut(setting.IncomingEmail.ReplyToAddress, setting.IncomingEmailTokenPlaceholder)
	if tokenSuffix == "" {
		return ""
	}
	for _, address := range addresses {
		if t := extractToken(address.Address, tokenPrefix, tokenSuffix); t != "" {
			return t
		}
	}
	return ""
}

type MailContent struct {
	Content     string
	Attachments []*Attachment
}

type Attachment struct {
	Name    string
	Content []byte
}

// getContentFromMailReader grabs the plain content and the attachments from the mail.
// A potential reply/signature gets stripped from the content.
func getContentFromMailReader(env *enmime.Envelope) *MailContent {
	attachments := make([]*Attachment, 0, len(env.Attachments))
	for _, attachment := range env.Attachments {
		attachments = append(attachments, &Attachment{
			Name:    attachment.FileName,
			Content: attachment.Content,
		})
	}

	return &MailContent{
		Content:     extractReply(env.Text),
		Attachments: attachments,
	}
}
