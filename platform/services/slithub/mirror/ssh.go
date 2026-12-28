// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mirror

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/egress"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"

	"golang.org/x/crypto/ssh"
)

var (
	// ActionHostKeyAccept records every acceptance of a host key, detected or entered manually.
	ActionHostKeyAccept = audit_model.Define("mirror_ssh_host_key_accept", "Accepted the SSH host key of a push mirror.")
	// ActionHostKeyReset records a detection that replaced an accepted host key.
	ActionHostKeyReset = audit_model.Define("mirror_ssh_host_key_reset", "Detected the SSH host key of a push mirror again.")

	sshUser = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
	sshHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	sshPort = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// dialTimeout equals the ssh ConnectTimeout of Env.
const dialTimeout = 10 * time.Second

// maxHostKeyLine bounds an entered host key; an RSA 16384 public key line is below 3 KiB.
const maxHostKeyLine = 8192

var errNotAccepted = errors.New("host key not accepted: accept the host key in the repository settings")

// validHost allows an IP literal or a plain DNS name only, so no URL text reaches the shell or reads as an option.
func validHost(h string) bool { return net.ParseIP(h) != nil || sshHost.MatchString(h) }

func parseSSH(addr string) (*url.URL, bool) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "ssh" || u.Opaque != "" || u.User == nil {
		return nil, false
	}
	if _, has := u.User.Password(); has || !sshUser.MatchString(u.User.Username()) {
		return nil, false
	}
	if (u.Port() != "" && !sshPort.MatchString(u.Port())) || !validHost(u.Hostname()) {
		return nil, false
	}
	return u, true
}

// IsSSH reports whether addr is an SSH push-mirror address this platform accepts.
func IsSSH(addr string) bool {
	_, ok := parseSSH(addr)
	return ok
}

// resolve returns the addresses of host after every one of them passed the migration allow and block lists.
func resolve(dest slithub_egress.Destination, host, port string) ([]net.IP, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	u := &url.URL{Scheme: "ssh", Host: net.JoinHostPort(host, port)}
	if err := egress.NewMigrationPolicy(dest).CheckResolved(u, ips); err != nil {
		return nil, err
	}
	return ips, nil
}

// CheckTarget refuses an SSH address outside the migration allow-list, or one that does not resolve.
func CheckTarget(_ context.Context, addr string) error {
	u, ok := parseSSH(addr)
	if !ok {
		return &git.ErrInvalidCloneAddr{IsProtocolInvalid: true}
	}
	if _, err := resolve(slithub_egress.DestMigration, u.Hostname(), util.IfZero(u.Port(), "22")); err != nil {
		log.Warn("SSH mirror target %s refused: %v", u.Hostname(), err)
		return &git.ErrInvalidCloneAddr{Host: u.Hostname(), IsPermissionDenied: true}
	}
	return nil
}

// Create generates the key pair of a new SSH push mirror and detects the host key; a detection failure keeps the
// mirror without a host key.
func Create(ctx context.Context, pm *repo_model.PushMirror, addr string) error {
	u, ok := parseSSH(addr)
	if !ok {
		return util.NewInvalidArgumentErrorf("not an SSH mirror address")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	encrypted, err := secret.EncryptSecret(setting.SecretKey, string(pem.EncodeToMemory(block)))
	if err != nil {
		return err
	}
	row := &slithub_mirror_model.MirrorSSH{
		PushMirrorID: pm.ID, RepoID: pm.RepoID,
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		PrivateKey: encrypted, Host: strings.ToLower(u.Hostname()), Port: util.IfZero(u.Port(), "22"),
	}
	if err := db.Insert(ctx, row); err != nil {
		return err
	}
	if err := Detect(ctx, pm.Repo, row, nil); err != nil {
		log.Warn("SSH mirror %d: host key not detected: %v", pm.ID, err)
	}
	return nil
}

// Detect reads the server's host key and stores it unaccepted; doer is nil when the mirror is created.
func Detect(ctx context.Context, repo *repo_model.Repository, row *slithub_mirror_model.MirrorSSH, doer *user_model.User) error {
	if err := slithub_egress.DestGit.Check(ctx, row.Host); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addr := net.JoinHostPort(row.Host, row.Port)
	// the dialer checks the address it connects to, so a hostname entry of the allow-list still matches
	policy := egress.NewMigrationPolicy(slithub_egress.DestGit)
	conn, err := policy.NewDialContext()(ctx, "tcp", addr)
	if err != nil {
		policy.SwitchFailed(row.Host, err) // slithub: BR-ADMIN-08-001
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(dialTimeout)); err != nil {
		return err
	}
	var key ssh.PublicKey
	stop := errors.New("host key read")
	_, _, _, err = ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: "git",
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
		},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { key = k; return stop },
	})
	if key == nil {
		policy.SwitchFailed(row.Host, err) // slithub: BR-ADMIN-08-001
		return fmt.Errorf("no host key: %w", err)
	}
	return replaceHostKey(ctx, repo, row, key, doer)
}

func replaceHostKey(ctx context.Context, repo *repo_model.Repository, row *slithub_mirror_model.MirrorSSH, key ssh.PublicKey, doer *user_model.User) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := current(ctx, row)
		if err != nil {
			return err
		}
		row.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		row.Fingerprint, row.Source = ssh.FingerprintSHA256(key), slithub_mirror_model.SourceDetected
		row.AcceptedUnix, row.AcceptedBy = 0, 0
		if err := slithub_mirror_model.SetHostKey(ctx, row); err != nil {
			return err
		}
		if doer == nil || old.AcceptedUnix == 0 {
			return nil
		}
		return slithub_audit.RecordTx(ctx, doer, ActionHostKeyReset, audit.ScopeFromRepository(repo), keyState(old), keyState(row))
	})
}

// current reads the row inside the transaction: another administrator may have changed it during the dial.
func current(ctx context.Context, row *slithub_mirror_model.MirrorSSH) (*slithub_mirror_model.MirrorSSH, error) {
	cur, err := slithub_mirror_model.Get(ctx, row.PushMirrorID)
	if err == nil && cur == nil {
		err = util.NewNotExistErrorf("the push mirror was removed")
	}
	return cur, err
}

func keyState(row *slithub_mirror_model.MirrorSSH) map[string]any {
	return map[string]any{"fingerprint": row.Fingerprint, "source": row.Source, "accepted": row.AcceptedUnix != 0}
}

// SetManual stores a host key the doer entered; entering it is the doer's verification.
func SetManual(ctx context.Context, repo *repo_model.Repository, row *slithub_mirror_model.MirrorSSH, line string, doer *user_model.User) error {
	var key ssh.PublicKey
	err := errors.New("too long")
	if len(line) <= maxHostKeyLine {
		key, _, _, _, err = ssh.ParseAuthorizedKey([]byte(line))
	}
	if err != nil {
		return util.ErrorWrap(util.ErrUnprocessableContent, "host_key: rule format: enter one public key line, as <type> <base64>")
	}
	row.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	row.Fingerprint, row.Source = ssh.FingerprintSHA256(key), slithub_mirror_model.SourceManual
	row.AcceptedUnix, row.AcceptedBy = time.Now().Unix(), doer.ID
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := current(ctx, row)
		if err != nil {
			return err
		}
		if err := slithub_mirror_model.SetHostKey(ctx, row); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionHostKeyAccept, audit.ScopeFromRepository(repo), keyState(old), keyState(row))
	})
}

// Accept accepts the detected host key when the doer names its current fingerprint.
func Accept(ctx context.Context, repo *repo_model.Repository, row *slithub_mirror_model.MirrorSSH, fingerprint string, doer *user_model.User) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		now := time.Now().Unix()
		ok := false
		if fingerprint != "" {
			var err error
			if ok, err = slithub_mirror_model.Accept(ctx, row.PushMirrorID, fingerprint, doer.ID, now); err != nil {
				return err
			}
		}
		if !ok {
			return util.ErrorWrap(util.ErrUnprocessableContent, "fingerprint: rule match: the fingerprint does not match the detected host key")
		}
		before := keyState(row)
		before["fingerprint"] = fingerprint
		row.Fingerprint, row.AcceptedUnix, row.AcceptedBy = fingerprint, now, doer.ID
		return slithub_audit.RecordTx(ctx, doer, ActionHostKeyAccept, audit.ScopeFromRepository(repo), before, keyState(row))
	})
}

// shellQuote quotes one argument for sh -c, which git runs GIT_SSH_COMMAND through.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// EnvFor is Env for a push mirror ID; a mirror without a row has no accepted host key.
func EnvFor(ctx context.Context, pushMirrorID int64) ([]string, func(), error) {
	row, err := slithub_mirror_model.Get(ctx, pushMirrorID)
	if err != nil {
		return nil, nil, err
	}
	if row == nil {
		return nil, nil, errNotAccepted
	}
	return Env(ctx, row)
}

// Env returns the process environment that pushes over SSH with the mirror's key to the checked address, accepting
// the accepted host key only. cleanup removes the key files.
func Env(ctx context.Context, row *slithub_mirror_model.MirrorSSH) ([]string, func(), error) {
	if row.AcceptedUnix == 0 {
		return nil, nil, errNotAccepted
	}
	if !validHost(row.Host) || !sshPort.MatchString(row.Port) {
		return nil, nil, errors.New("host: rule ssh_host: the mirror host is not a plain host name or IP address")
	}
	if err := slithub_egress.DestGit.Check(ctx, row.Host); err != nil {
		return nil, nil, err
	}
	ips, err := resolve(slithub_egress.DestGit, row.Host, row.Port)
	if err != nil {
		// the resolver and policy texts name addresses and the DNS server: log them, never store them in last_error
		log.Warn("SSH mirror %d: %s refused: %v", row.PushMirrorID, row.Host, err)
		return nil, nil, fmt.Errorf("remote address is not allowed: %w", &git.ErrInvalidCloneAddr{Host: row.Host, IsPermissionDenied: true})
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(row.HostKey))
	if err != nil {
		return nil, nil, fmt.Errorf("stored host key: %w", err)
	}
	private, err := secret.DecryptSecret(setting.SecretKey, row.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt the mirror key: %w", err)
	}
	dir, err := os.MkdirTemp("", "slithub-mirror-ssh-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Error("remove mirror key files: %v", err)
		}
	}
	keyFile, knownHosts := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	err = os.WriteFile(keyFile, []byte(private), 0o600)
	if err == nil {
		err = os.WriteFile(knownHosts, []byte(row.Host+" "+row.HostKey+"\n"), 0o600)
	}
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	algorithm := hostKey.Type()
	if algorithm == ssh.KeyAlgoRSA { // the key type ssh-rsa signs with SHA-2
		algorithm = ssh.KeyAlgoRSASHA512 + "," + ssh.KeyAlgoRSASHA256
	}
	args := []string{"ssh", "-F", "/dev/null", "-i", shellQuote(keyFile)}
	for _, o := range []string{
		"IdentitiesOnly=yes", "UserKnownHostsFile=" + knownHosts, "GlobalKnownHostsFile=/dev/null",
		"StrictHostKeyChecking=yes", "HostKeyAlias=" + row.Host, "HostName=" + ips[0].String(),
		"HostKeyAlgorithms=" + algorithm, "BatchMode=yes", "ProxyCommand=none", "ConnectTimeout=10",
	} {
		args = append(args, "-o", shellQuote(o))
	}
	return append(os.Environ(), "GIT_SSH_COMMAND="+strings.Join(args, " ")), cleanup, nil
}
