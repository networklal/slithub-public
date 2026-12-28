// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lightmarkup

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"html"
	"io"
	"os/exec"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/markup"
	"gitea.dev/modules/process"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/translation"
)

//go:embed rst.py
var rstScript string

// The commands hold constants only: no page name, path or URL ever reaches them; the page text goes to stdin.
// They are variables so that Go tests can replace them with stubs (no tool is in the Go test image).
var (
	asciidocArgv = []string{"/usr/bin/asciidoctor", "-S", "secure", "-e", "-a", "showtitle", "-o", "-", "-"}
	rstArgv      = []string{"/usr/bin/python3", "-I", "-c", rstScript}
)

// The limits of a tool run; no operator sets them, only Go tests change them and restore them (A-417 N2).
var (
	maxToolInput  = 1 << 20          // a larger page shows its source and starts no process; rst.py repeats it
	maxToolOutput = 5 << 20          // the process is stopped, the source is shown
	toolTimeout   = 10 * time.Second // wall time, the wait for a slot included
	toolSlots     = make(chan struct{}, 4)
)

var (
	errOutputLimit = errors.New("output limit")
	errInputLimit  = errors.New("input limit")
	errNoSlot      = errors.New("no free slot in time")
)

// cappedBuffer fails once the output passes the cap, and stops the process.
type cappedBuffer struct {
	buf      bytes.Buffer // not embedded: its ReadFrom would let io.Copy pass the cap
	cancel   context.CancelFunc
	exceeded bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxToolOutput {
		b.exceeded = true
		b.cancel()
		return 0, errOutputLimit
	}
	return b.buf.Write(p)
}

// runTool runs one command with 1 GiB of address space, 10 s of processor time, no file writes, an empty
// environment and a wall time limit.
func runTool(ctx context.Context, argv []string, in []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	select {
	case toolSlots <- struct{}{}:
		defer func() { <-toolSlots }()
	case <-ctx.Done():
		return nil, errNoSlot
	}
	const limits = `ulimit -v 1048576 && ulimit -t 10 && ulimit -f 0 && exec "$@"`
	cmd := process.CommandContext(ctx, "/bin/sh", append([]string{"-c", limits, "sh"}, argv...)...).
		WithOnCancelForceKill(nil).
		WithDir("/")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=/nonexistent"}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(in)
	out := &cappedBuffer{cancel: cancel}
	cmd.Stdout = out // stderr is discarded: it can quote page text
	err := cmd.Run()
	switch {
	case out.exceeded:
		return nil, errOutputLimit
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, err
	}
	return out.buf.Bytes(), nil
}

// toolRenderer renders through a command of the image. It is no ExternalRenderer, so the sanitizer is always on.
type toolRenderer struct {
	name, ext string
	argv      *[]string
}

func (r toolRenderer) Name() string                                { return r.name }
func (r toolRenderer) FileNamePatterns() []string                  { return []string{"*" + r.ext} }
func (toolRenderer) SanitizerRules() []setting.MarkupSanitizerRule { return nil }
func (toolRenderer) NeedPostProcess() bool                         { return true }

// Render writes the tool's output only after it succeeded inside every limit, and the escaped source otherwise.
// It returns no render error, which the wiki view would answer with status 500.
func (r toolRenderer) Render(ctx *markup.RenderContext, input io.Reader, output io.Writer) error {
	source, err := io.ReadAll(input)
	if err != nil {
		return err
	}
	source = bytes.ToValidUTF8(source, []byte("�"))
	var out []byte
	if len(source) > maxToolInput {
		err = errInputLimit
	} else {
		out, err = runTool(ctx, *r.argv, source)
	}
	if err != nil {
		if ctx.Err() == nil {
			var exit *exec.ExitError
			reason := err.Error()
			if errors.As(err, &exit) {
				reason = exit.String()
			}
			log.Warn("wiki page not rendered by %s: %s", r.name, reason)
		}
		locale, ok := ctx.Value(translation.ContextKey).(translation.Locale)
		if !ok {
			locale = translation.NewLocale("")
		}
		out = []byte("<p><em>" + html.EscapeString(locale.TrString("slithub.wiki.render_failed")) + "</em></p><pre><code>" + html.EscapeString(string(source)) + "</code></pre>")
	}
	_, err = output.Write(out)
	return err
}
