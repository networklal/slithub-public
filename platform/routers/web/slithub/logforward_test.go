// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refused CA bundle is reported in its own section after the redirect; the submitted text is never sent back
// (BR-ADMIN-07-004).
func TestLogforwardRefusalReachesTheSectionWithoutTheInput(t *testing.T) {
	prepareAudited(t, registry.KeyLogforwardCABundle, "")
	const input = "-----BEGIN CERTIFICATE-----\nbm90LWEtY2VydA==\n-----END CERTIFICATE-----"

	ctx, resp := contexttest.MockContext(t, "POST /-/admin/config/settings/logforward")
	contexttest.LoadUser(t, ctx, 1)
	web.SetForm(ctx, &LogforwardSettingsForm{Bundle: input})
	LogforwardSettingsPost(ctx)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Contains(t, ctx.Flash.ErrorMsg, "block 1 is not a CA certificate")
	cookie := ctx.Flash.Encode()
	assert.NotContains(t, cookie, "bm90LWEtY2VydA")

	ctx, _ = contexttest.MockContext(t, "GET /-/admin/config/settings")
	flash := middleware.ParseCookieFlashMessage(cookie)
	require.NotNil(t, flash)
	ctx.Data["Flash"] = flash
	LogforwardSettingsData(ctx)
	data := reflect.ValueOf(ctx.Data["SlithubLogforward"])
	assert.Contains(t, data.FieldByName("Error").String(), "block 1 is not a CA certificate")
	assert.Empty(t, data.FieldByName("Saved").String())
	assert.Empty(t, data.FieldByName("Bundle").String())
	assert.Equal(t, "1", data.FieldByName("Block").String())
}

// A receiver refusal keeps its own text: receiver name and reason, no block summary.
func TestCABlockNumber(t *testing.T) {
	assert.Equal(t, "2", caBlockNumber("value: rule ca_bundle: block 2 is not a CA certificate: x509: malformed certificate"))
	assert.Empty(t, caBlockNumber("value: rule ca_bundle: receiver siem (logs.example:6514): x509: certificate signed by unknown authority"))
}

// Clearing checks nothing and says so; a save reports the check that ran (BR-ADMIN-07-004).
func TestLogforwardMessages(t *testing.T) {
	prepareAudited(t, registry.KeyLogforwardCABundle, "")
	var did registry.CABundleReport
	t.Cleanup(test.MockVariableValue(&registry.CABundleVerify, func(ctx context.Context, _ string) error {
		*registry.CABundleReportFrom(ctx) = did
		return nil
	}))
	post := func(bundle string) string {
		ctx, _ := contexttest.MockContext(t, "POST /-/admin/config/settings/logforward")
		contexttest.LoadUser(t, ctx, 1)
		web.SetForm(ctx, &LogforwardSettingsForm{Bundle: bundle})
		LogforwardSettingsPost(ctx)
		require.Empty(t, ctx.Flash.ErrorMsg)
		return ctx.Flash.SuccessMsg
	}
	assert.Equal(t, "slithub.logforward.cleared", post(""))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	did = registry.CABundleReport{Off: true}
	assert.Equal(t, "slithub.logforward.saved_off", post(ca))
	did = registry.CABundleReport{}
	assert.Equal(t, "slithub.logforward.saved_none", post(ca))
	did = registry.CABundleReport{Checked: 2}
	assert.Contains(t, post(ca), "slithub.logforward.saved_checked")
}

// opsBlock returns the command block of the operations documentation that holds marker, as the page prints it.
func opsBlock(t *testing.T, marker string) string {
	page, err := os.ReadFile("../../../templates/slithub/admin/ops_docs.tmpl")
	require.NoError(t, err)
	for _, m := range regexp.MustCompile(`(?s)<pre[^>]*><code>(.*?)</code></pre>`).FindAllStringSubmatch(string(page), -1) {
		if strings.Contains(m[1], marker) {
			return regexp.MustCompile("\\{\\{`(.*?)`\\}\\}").ReplaceAllString(strings.ReplaceAll(m[1], "\r", ""), "$1")
		}
	}
	require.FailNow(t, "no block holds "+marker)
	return ""
}

// Full-length IDs, as Docker prints them.
var (
	oldContainer   = strings.Repeat("a", 64)
	newContainer   = strings.Repeat("b", 64)
	otherContainer = strings.Repeat("c", 64)
	oldImage       = "sha256:" + strings.Repeat("1", 64)
	newImage       = "sha256:" + strings.Repeat("2", 64)
	otherImage     = "sha256:" + strings.Repeat("3", 64)
	neverStarted   = "created 0001-01-01T00:00:00Z " + newImage
)

// opsRun is the world one block runs in. fail: a step that returns 1 without output; late: a step that prints its
// output and then returns 1.
type opsRun struct {
	fail, late                                string
	state, current, previous, candidate, rows string
	noRecords                                 bool
	records                                   map[string]string // overrides one record file
}

// run runs a block with a stub docker and returns the docker calls and whether the shell ended with status 0.
func (r opsRun) run(t *testing.T, block string) (string, bool) {
	home := t.TempDir()
	if !r.noRecords {
		files := map[string]string{"versions-before": "331\n5\n", "image-before": oldImage + "\n", "container-new": newContainer + "\n"}
		maps.Copy(files, r.records)
		for name, content := range files {
			require.NoError(t, os.WriteFile(home+"/slithub-"+name+".txt", []byte(content), 0o600))
		}
	}
	stub := `docker() {
	echo "$*" >>"$HOME/calls"
	case "$*" in *"$FAIL"*) return 1 ;; esac
	case "$*" in
	*"ps -q app"*) echo "$OLD" ;;
	*"ps -aq app"*) echo "$CURRENT" ;;
	"image inspect"*slithub/server:before-update) echo "$PREVIOUS" ;;
	"image inspect"*) echo "$CANDIDATE" ;;
	inspect*State*) [ "$4" = "$RECORDED" ] && echo "$STATE" || echo "created 0001-01-01T00:00:00Z $CANDIDATE" ;;
	inspect*) [ -n "$4" ] && echo "$OLDIMAGE" ;; # real docker refuses an empty container name
	*psql*) printf '%b' "$ROWS" ;;
	esac || return 1
	case "$*" in *"$LATE"*) return 1 ;; esac
}
cat() {
	command cat "$@" || return 1
	case "cat $*" in *"$LATE"*) return 1 ;; esac
}
`
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	cmd := exec.CommandContext(t.Context(), "sh", "-c", stub+block)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "FAIL=" + or(r.fail, "no-such-step"), "LATE=" + or(r.late, "no-such-step"),
		"STATE=" + or(r.state, neverStarted), "CURRENT=" + or(r.current, newContainer), "PREVIOUS=" + or(r.previous, oldImage),
		"CANDIDATE=" + or(r.candidate, newImage), "ROWS=" + or(r.rows, `331\n5\n`),
		"OLD=" + oldContainer, "OLDIMAGE=" + oldImage, "RECORDED=" + newContainer,
	}
	err := cmd.Run()
	calls, _ := os.ReadFile(home + "/calls")
	return string(calls), err == nil
}

// Git Bash rewrites a container path such as /data/git/backup.zip for a Windows docker client. A shell stub on Linux
// cannot show that, so the setting is asserted (BR-ADMIN-04-009).
func TestOpsDocsBlocksKeepContainerPaths(t *testing.T) {
	for _, marker := range []string{"gitea backup", `cat "$HOME/slithub-container-new.txt"`, "gitea restore"} {
		assert.True(t, strings.HasPrefix(opsBlock(t, marker), "export MSYS_NO_PATHCONV=1 &&\n"), marker)
	}
}

// The restore block of the operations documentation starts the application only after every step worked (SEC-S48c).
func TestOpsDocsRestoreNeverStartsAfterFailure(t *testing.T) {
	block := opsBlock(t, "gitea restore")
	assert.NotContains(t, block, "compose run", "a restore never goes through the compose service")
	for fail, started := range map[string]bool{"gitea restore": false, "compose stop": false, "tag slithub": false, "test -s": false, "regenerate keys": false, "image inspect": false, "no-such-step": true} {
		calls, ok := opsRun{fail: fail}.run(t, block)
		assert.Equal(t, started, ok, "status, failing step %q", fail)
		assert.Equal(t, started, strings.Contains(calls, "compose up"), "failing step %q: %s", fail, calls)
		if started {
			assert.Regexp(t, `(?s)compose stop.*tag slithub.*gitea restore.*regenerate keys.*compose up`, calls)
		}
	}
	for name, r := range map[string]opsRun{
		"no record":                  {fail: "image inspect", noRecords: true},
		"another previous image":     {previous: otherImage},
		"inspect prints, then fails": {late: "image inspect"},
		"record read fails":          {late: "image-before"},
		"short image ID":             {previous: "sha256:11", records: map[string]string{"image-before": "sha256:11\n"}},
	} {
		calls, ok := r.run(t, block)
		assert.False(t, ok, name)
		assert.NotContains(t, calls, "compose up", name)
		assert.NotContains(t, calls, "tag slithub", name)
	}
}

// The restore of a move runs outside the compose service too (BR-ADMIN-04-010).
func TestOpsDocsMoveRestoresWithoutCompose(t *testing.T) {
	page, err := os.ReadFile("../../../templates/slithub/admin/ops_docs.tmpl")
	require.NoError(t, err)
	assert.NotRegexp(t, `compose (run|exec)[^\n]*gitea restore`, string(page))
	assert.Contains(t, string(page), "<code class=\"tw-break-anywhere\">docker run --rm -u git --network &lt;network&gt; -v &lt;data volume&gt;:/data &lt;image ID&gt; gitea restore -f /data/git/move.zip</code>")
}

// Without a restore the previous image starts only on positive proof that the new one never started (SEC-S48c).
func TestOpsDocsRollbackNeedsEvidence(t *testing.T) {
	block := opsBlock(t, `cat "$HOME/slithub-container-new.txt"`)
	calls, ok := opsRun{}.run(t, block)
	assert.True(t, ok)
	assert.Contains(t, calls, "compose up")
	for name, r := range map[string]opsRun{
		"started once":                 {state: "exited 2026-12-14T01:02:03Z " + newImage},
		"running":                      {state: "running 2026-12-14T01:02:03Z " + newImage},
		"created but started":          {state: "created 2026-12-14T01:02:03Z " + newImage},
		"another image":                {state: "created 0001-01-01T00:00:00Z " + oldImage},
		"replaced, IDs differ":         {current: otherContainer},
		"ran, then replaced":           {state: "exited 2026-12-14T01:02:03Z " + newImage, current: otherContainer},
		"two containers":               {current: newContainer + "\n" + otherContainer},
		"state not readable":           {fail: "State"},
		"state prints, then fails":     {late: "State"},
		"no container":                 {fail: "ps -aq"},
		"ps prints, then fails":        {late: "ps -aq"},
		"version not readable":         {fail: "psql"},
		"psql prints, then fails":      {late: "psql"},
		"version changed":              {rows: `332\n5\n`},
		"three rows":                   {rows: `331\n5\n7\n`},
		"a row that is no number":      {rows: `331\nERROR\n`},
		"other previous image":         {previous: otherImage},
		"new image is the old one":     {candidate: oldImage, state: "created 0001-01-01T00:00:00Z " + oldImage},
		"no record":                    {fail: "psql", noRecords: true},
		"no record, no previous":       {fail: "image inspect -f {{.Id}} slithub/server:before-update", noRecords: true},
		"no container record":          {records: map[string]string{"container-new": ""}},
		"container record read fails":  {late: "container-new"},
		"image record read fails":      {late: "image-before"},
		"version record read fails":    {late: "versions-before"},
		"two records in one file":      {records: map[string]string{"container-new": newContainer + "\n" + otherContainer + "\n"}},
		"short container ID in record": {current: "cid", records: map[string]string{"container-new": "cid\n"}},
	} {
		calls, ok := r.run(t, block)
		assert.False(t, ok, name)
		assert.NotContains(t, calls, "compose up", name)
		assert.NotContains(t, calls, "tag slithub", name)
	}

	upgrade := opsBlock(t, "gitea backup")
	calls, ok = opsRun{noRecords: true}.run(t, upgrade)
	assert.True(t, ok)
	assert.Contains(t, calls, "compose up")
	assert.Regexp(t, `(?s)gitea backup.*compose up --no-start.*inspect.*\nstart `+newContainer+`\n`, calls)
	for _, fail := range []string{"gitea backup", "test -s", "ps -q", "psql"} {
		calls, ok := opsRun{fail: fail, noRecords: true}.run(t, upgrade)
		assert.False(t, ok, fail)
		assert.NotContains(t, calls, "compose up", "failing step %q", fail)
	}
	for name, r := range map[string]opsRun{
		"records of an earlier run":   {},
		"psql prints, then fails":     {noRecords: true, late: "psql"},
		"three rows":                  {noRecords: true, rows: `331\n5\n7\n`},
		"create fails":                {noRecords: true, fail: "--no-start"},
		"ps prints, then fails":       {noRecords: true, late: "ps -aq"},
		"new container already ran":   {noRecords: true, state: "exited 2026-12-14T01:02:03Z " + newImage},
		"state prints, then fails":    {noRecords: true, late: "State"},
		"new image is the old one":    {noRecords: true, candidate: oldImage},
		"dev-prev is not the running": {noRecords: true, previous: otherImage},
	} {
		calls, ok := r.run(t, upgrade)
		assert.False(t, ok, name)
		assert.NotContains(t, calls, "\nstart ", name)
	}
}
