// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package logfmt holds the slithub log streams, the JSON and text formatters with redaction and the
// runtime level override (contract C5 4.2, S12, BR-ADMIN-07-002, BR-ADMIN-07-003).
// It imports modules/log, never modules/setting, which imports it through hook 1.
package logfmt

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/credtype"

	"github.com/prometheus/client_golang/prometheus"
)

// Streams are the seven slithub loggers of C5 4.1; each writes the file its writer names.
var Streams = []string{"slithub_web", "slithub_api", "slithub_git", "slithub_audit", "slithub_jobs", "slithub_webhooks", "slithub_importexport"}

// Fields is one structured log line; the formatter merges it at the top level.
type Fields map[string]any

// FieldsFormat is the sentinel format string of a structured line written by Write.
const FieldsFormat = "\x00slithub-fields\x00%v"

// WriteErrors counts failed writes per writer (hook 3, BR-ADMIN-07-004).
var WriteErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "slithub_log_write_errors_total",
	Help: "Log messages a writer failed to write, per writer (contract C5 4.4).",
}, []string{"writer"})

func init() {
	prometheus.MustRegister(WriteErrors)
	log.SlithubWriteError = func(writer string) { WriteErrors.WithLabelValues(writer).Inc() }
	log.SlithubLevelFor = LevelFor
}

// Enabled reports whether a stream logger has a writer (CLI processes have none).
func Enabled(logger string) bool { return log.IsLoggerEnabled(logger) }

// Write logs one structured line to a slithub stream logger; "stream" is the logger name without "slithub_".
func Write(logger string, level log.Level, f Fields) {
	if !Enabled(logger) {
		return
	}
	f["stream"] = strings.TrimPrefix(logger, "slithub_")
	log.GetLogger(logger).Log(1, &log.Event{Level: level}, FieldsFormat, f)
}

// Formatter is the writer formatter set on every writer by hook 2: structured lines always render as JSON;
// other events render as JSON when the writer's SLITHUB_JSON is true, else as upstream text; free text is redacted.
func Formatter(asJSON bool) log.EventFormatter {
	return func(mode *log.WriterMode, event *log.Event, msgFormat string, msgArgs ...any) []byte {
		if msgFormat == FieldsFormat && len(msgArgs) == 1 {
			if f, ok := msgArgs[0].(Fields); ok {
				return jsonLine(event, f)
			}
		}
		if asJSON {
			stream := "app"
			if mode != nil && mode.Prefix == "exceptions" {
				stream = "exceptions"
			}
			f := Fields{"stream": stream, "msg": Redact(event.MsgSimpleText)}
			if event.Filename != "" {
				f["caller"] = event.Filename + ":" + strconv.Itoa(event.Line)
			}
			return jsonLine(event, f)
		}
		return []byte(Redact(string(log.EventFormatTextMessage(mode, event, msgFormat, msgArgs...))))
	}
}

func jsonLine(event *log.Event, f Fields) []byte {
	out := make(map[string]any, len(f)+2)
	t := event.Time
	if t.IsZero() {
		t = time.Now()
	}
	out["time"] = t.UTC().Format(time.RFC3339Nano)
	out["level"] = strings.ToLower(event.Level.String())
	for k, v := range f {
		out[k] = v
	}
	b, err := json.Marshal(out)
	if err != nil {
		b, _ = json.Marshal(map[string]any{"time": out["time"], "level": out["level"], "stream": f["stream"], "msg": "unencodable log line"})
	}
	return append(b, '\n')
}

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`), "[redacted]"},
	{regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)((?:password|passwd|token|secret|access_token|api_key|authorization|private_key)["']?\s*[=:]\s*)("[^"]*"|[^\s&"',;]+)`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]*(?::[^/\s]*)?@`), "${1}[redacted]@"},
	{regexp.MustCompile(`\bgt[a-z]_[A-Za-z0-9_]+`), "[redacted]"},
	{credtype.ValueRegexp(), "[redacted]"}, // prefixed credentials of the catalogue (contract S39, BR-IAM-05-001)
	{regexp.MustCompile(`\b[0-9a-fA-F]{40}\b`), "[redacted]"},
	{inviteRule, inviteRepl}, // invitation bearer links (X12a 4.5, D-95)
}

// inviteRule masks the token segment of the invitation bearer links /repo/invite/{token} and /org/invite/{token}, also
// with encoded slashes, as the redirect_to parameter of the sign-in page holds them (BR-IAM-02-001).
var inviteRule = regexp.MustCompile(`((?:/|%2[Ff])(?:repo|org)(?:/|%2[Ff])invite(?:/|%2[Ff]))[^/?#\s"]+`)

const inviteRepl = "${1}[redacted]"

// Redact replaces secret values in free text with [redacted] (C5 4.2; shortcut: one regexp pass per rule
// and line, a per-writer opt-out if volume demands it).
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// RedactPath masks the invitation token of a request path; only the invitation rule applies, so commit IDs
// and other path segments stay readable (X15-03, D-137).
func RedactPath(p string) string { return inviteRule.ReplaceAllString(p, inviteRepl) }
