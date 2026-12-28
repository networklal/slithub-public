// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mail

import (
	"bufio"
	"encoding/base64"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
	"gitea.dev/modules/test"
	"gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSMTP accepts one session on 127.0.0.1 and returns the commands it received.
func fakeSMTP(t *testing.T, withAuth bool) (port string, commands func() []string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var got []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("220 fake")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					w("250 ok")
				}
				continue
			}
			mu.Lock()
			got = append(got, line)
			mu.Unlock()
			cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
			switch cmd {
			case "EHLO", "HELO":
				if withAuth {
					w("250-fake")
					w("250 AUTH PLAIN LOGIN")
				} else {
					w("250 fake")
				}
			case "AUTH":
				w("235 ok")
			case "DATA":
				inData = true
				w("354 go")
			case "QUIT":
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, func() []string {
		l.Close()
		<-done
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

func sendOnce(t *testing.T, withAuth bool) ([]string, error) {
	port, commands := fakeSMTP(t, withAuth)
	defer test.MockVariableValue(&setting.MailService, &setting.Mailer{Protocol: "smtp", SMTPAddr: "127.0.0.1", SMTPPort: port})()
	err := (&sender.SMTPSender{}).Send("from@example.com", []string{"to@example.com"}, strings.NewReader("Subject: x\r\n\r\nbody\r\n"))
	return commands(), err
}

func TestSMTPAuthFromFile(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "app.ini")
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()
	require.NoError(t, mailcred.Write("relay-user-x3", "relay-pw-x3")) // secret-scan:fixture (dummy)

	got, err := sendOnce(t, true)
	require.NoError(t, err)
	authAt, mailAt := -1, -1
	for i, c := range got {
		if strings.HasPrefix(c, "AUTH PLAIN") {
			authAt = i
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(c, "AUTH PLAIN")))
			assert.Equal(t, "\x00relay-user-x3\x00relay-pw-x3", string(raw)) // secret-scan:fixture (dummy)
		}
		if strings.HasPrefix(strings.ToUpper(c), "MAIL FROM") && mailAt < 0 {
			mailAt = i
		}
	}
	assert.GreaterOrEqual(t, authAt, 0, "AUTH PLAIN sent")
	assert.Greater(t, mailAt, authAt, "MAIL FROM after AUTH")

	got, err = sendOnce(t, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not support AUTH")
	for _, c := range got {
		assert.False(t, strings.HasPrefix(strings.ToUpper(c), "MAIL FROM"), "no MAIL FROM without AUTH")
	}
}
