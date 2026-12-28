// Copyright 2024 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sender

import (
	"context" // slithub: 0004
	"errors"
	"io"

	"gitea.dev/modules/setting"                       // slithub: 0004
	slithub_egress "gitea.dev/modules/slithub/egress" // slithub: 0004
)

type Sender interface {
	Send(from string, to []string, msg io.WriterTo) error
}

var Send = send

func send(sender Sender, msg *Message) error {
	m := msg.ToMessage()
	froms := m.GetFrom()
	to, err := m.GetRecipients()
	if err != nil {
		return err
	}

	// TODO: implement sending from multiple addresses
	if len(froms) == 0 {
		// FIXME: no idea why sometimes the "froms" can be empty, need to figure out the root problem
		return errors.New("no FROM specified")
	}
	if err := slithub_egress.DestMailer.Check(context.Background(), setting.MailService.SMTPAddr); err != nil { // slithub: 0004
		return err // slithub: 0004
	} // slithub: 0004
	err = sender.Send(froms[0].Address, to, m) // slithub: BR-ADMIN-08-001
	if err != nil {                            // slithub: BR-ADMIN-08-001
		slithub_egress.DestMailer.Failed(setting.MailService.SMTPAddr, err) // slithub: BR-ADMIN-08-001
	} // slithub: BR-ADMIN-08-001
	return err // slithub: BR-ADMIN-08-001
}
