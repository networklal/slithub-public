// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import ( // slithub: BR-MIG-01-007
	"strings" // slithub: BR-MIG-01-007

	"gitea.dev/modules/log"                               // slithub: BR-MIG-01-007
	slithub_oauthapp "gitea.dev/modules/slithub/oauthapp" // slithub: BR-MIG-01-007
) // slithub: BR-MIG-01-007

// Migrations settings
var Migrations = struct {
	MaxAttempts     int
	RetryBackoff    int
	EgressMode      string
	AllowedHostList string
	BlockedHostList string
	SkipTLSVerify   bool
	// The OAuth application of the GitHub-family host; SlithubGithubOAuthURL is empty while OAuth is not configured. // slithub: BR-MIG-01-007
	SlithubGithubOAuthURL          string // slithub: BR-MIG-01-007
	SlithubGithubOAuthClientID     string // slithub: BR-MIG-01-007
	SlithubGithubOAuthClientSecret string // slithub: BR-MIG-01-007
}{
	MaxAttempts:  3,
	RetryBackoff: 3,
	EgressMode:   "lax",
}

func loadMigrationsFrom(rootCfg ConfigProvider) {
	sec := rootCfg.Section("migrations")
	Migrations.MaxAttempts = sec.Key("MAX_ATTEMPTS").MustInt(Migrations.MaxAttempts)
	Migrations.RetryBackoff = sec.Key("RETRY_BACKOFF").MustInt(Migrations.RetryBackoff)

	egressModeSet := sec.HasKey("EGRESS_MODE")
	Migrations.EgressMode = normalizePolicyMode(sec.Key("EGRESS_MODE").String())

	deprecatedSetting(rootCfg, "migrations", "ALLOWED_DOMAINS", "migrations", "ALLOWED_HOST_LIST", "v28.0.0")
	deprecatedSetting(rootCfg, "migrations", "BLOCKED_DOMAINS", "migrations", "BLOCKED_HOST_LIST", "v28.0.0")
	deprecatedSetting(rootCfg, "migrations", "ALLOW_LOCALNETWORKS", "migrations", "ALLOWED_HOST_LIST", "v28.0.0")
	Migrations.AllowedHostList = ConfigSectionKeyString(sec, "ALLOWED_HOST_LIST")
	if Migrations.AllowedHostList == "" {
		var hosts []string
		for host := range strings.SplitSeq(ConfigSectionKeyString(sec, "ALLOWED_DOMAINS"), ",") {
			if host = strings.TrimSpace(host); host != "" {
				hosts = append(hosts, host+":*")
			}
		}
		if len(hosts) > 0 && !egressModeSet {
			Migrations.EgressMode = "strict" // ALLOWED_DOMAINS allowed only its hosts, on any port
		}
		if ConfigSectionKeyBool(sec, "ALLOW_LOCALNETWORKS") {
			hosts = append(hosts, "private:*", "loopback:*")
		}
		Migrations.AllowedHostList = strings.Join(hosts, ",")
	}
	Migrations.BlockedHostList = ConfigSectionKeyString(sec, "BLOCKED_HOST_LIST", ConfigSectionKeyString(sec, "BLOCKED_DOMAINS"))
	checkHostList("[migrations] ALLOWED_HOST_LIST", Migrations.AllowedHostList, false)
	checkHostList("[migrations] BLOCKED_HOST_LIST", Migrations.BlockedHostList, true)

	Migrations.SkipTLSVerify = sec.Key("SKIP_TLS_VERIFY").MustBool(false)
	loadSlithubGithubOAuth(sec) // slithub: BR-MIG-01-007
}

// loadSlithubGithubOAuth reads the keys; oauthapp.Address decides whether OAuth is on. // slithub: BR-MIG-01-007
func loadSlithubGithubOAuth(sec ConfigSection) { // slithub: BR-MIG-01-007
	id := sec.Key("SLITHUB_GITHUB_OAUTH_CLIENT_ID").String()                                                                                 // slithub: BR-MIG-01-007
	secret := loadSecret(sec, "SLITHUB_GITHUB_OAUTH_CLIENT_SECRET_URI", "SLITHUB_GITHUB_OAUTH_CLIENT_SECRET")                                // slithub: BR-MIG-01-007
	address, problem := slithub_oauthapp.Address(id, secret, sec.Key("SLITHUB_GITHUB_OAUTH_URL").String())                                   // slithub: BR-MIG-01-007
	Migrations.SlithubGithubOAuthURL, Migrations.SlithubGithubOAuthClientID, Migrations.SlithubGithubOAuthClientSecret = address, id, secret // slithub: BR-MIG-01-007
	if problem != "" {                                                                                                                       // slithub: BR-MIG-01-007
		log.Error("[migrations] GitHub OAuth is off: %s", problem) // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	if strings.HasPrefix(address, "http://") { // slithub: BR-MIG-01-007
		log.Warn("[migrations] SLITHUB_GITHUB_OAUTH_URL uses http: the client secret and the tokens are sent unencrypted") // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
} // slithub: BR-MIG-01-007
