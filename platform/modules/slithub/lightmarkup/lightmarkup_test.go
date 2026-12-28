// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lightmarkup

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/markup"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRDoc(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"= A\n====== F", "<h1>A</h1>\n<h6>F</h6>\n"},
		{"*s* _e_ +c+", "<p><strong>s</strong> <em>e</em> <code>c</code></p>\n"},
		{"* a\n- b\n\n1. c", "<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n<ol>\n<li>c</li>\n</ol>\n"},
		{"para\n  x < y\n", "<p>para</p>\n<pre><code>x &lt; y</code></pre>\n"},
		{"{t}[https://e.test/a]", "<p><a href=\"https://e.test/a\">t</a></p>\n"},
		{"{r}[Other]", "<p><a href=\"Other\">r</a></p>\n"},
		{"see http://e.test/?a=1&b=2", "<p>see <a href=\"http://e.test/?a=1&amp;b=2\">http://e.test/?a=1&amp;b=2</a></p>\n"},
		{"{x}[javascript:alert(1)] {y}[data:text/html,z]", "<p>{x}[javascript:alert(1)] {y}[data:text/html,z]</p>\n"},
		{`<script>"&'`, "<p>&lt;script&gt;&#34;&amp;&#39;</p>\n"},
		{"a\r\nb\r\n", "<p>a\nb</p>\n"},
		{"snake_case_name 2*3*4 *open", "<p>snake_case_name 2*3*4 *open</p>\n"},
	} {
		assert.Equal(t, tc.want, renderRDoc(tc.in), "%q", tc.in)
	}
}

// a quadratic renderer takes 16 times as long on 4 times the input
func TestLinear(t *testing.T) {
	for _, fragment := range []string{"*_", "`", "[", "{", "link:", "*a ", "{a}["} {
		run := func(size int) time.Duration {
			in := strings.Repeat(fragment, size/len(fragment))
			start := time.Now()
			renderRDoc(in)
			return time.Since(start)
		}
		small, large := run(1<<20), run(4<<20)
		assert.Less(t, large, 30*time.Second, fragment)
		assert.LessOrEqual(t, large, 8*small+time.Second, fragment)
	}
}

func render(t *testing.T, r markup.Renderer, in string) string {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, markup.RenderWithRenderer(markup.NewRenderContext(t.Context()).WithMarkupType(r.Name()), r, strings.NewReader(in), &out))
	return out.String()
}

func TestRDocSanitized(t *testing.T) {
	out := render(t, ForExt(".rdoc"), `{a" onclick="x}[https://e.test/] <b onclick=x>`)
	assert.NotRegexp(t, `<[^>]* onclick`, out)
	assert.NotContains(t, out, "<b ")
}

func TestForExt(t *testing.T) {
	for ext, name := range map[string]string{".adoc": "slithub-asciidoc", ".rst": "slithub-rst", ".rdoc": "slithub-rdoc"} {
		r := ForExt(ext)
		require.NotNil(t, r, ext)
		assert.Equal(t, name, r.Name())
		_, external := r.(markup.ExternalRenderer)
		assert.False(t, external, "the sanitizer can never be switched off")
	}
	assert.Nil(t, ForExt(".md"))
	assert.Nil(t, ForExt(".txt"))
}

func stub(t *testing.T, script string) markup.Renderer {
	t.Helper()
	argv := []string{"/bin/sh", "-c", script}
	return toolRenderer{name: "slithub-rst", ext: ".rst", argv: &argv}
}

func restoreLimits(t *testing.T) {
	in, out, timeout, slots := maxToolInput, maxToolOutput, toolTimeout, toolSlots
	t.Cleanup(func() { maxToolInput, maxToolOutput, toolTimeout, toolSlots = in, out, timeout, slots })
}

func TestToolFallback(t *testing.T) {
	restoreLimits(t)
	fallback := func(script, in string) {
		t.Helper()
		var out bytes.Buffer
		require.NoError(t, stub(t, script).Render(markup.NewRenderContext(t.Context()), strings.NewReader(in), &out))
		assert.Contains(t, out.String(), "<pre><code>")
		assert.NotContains(t, out.String(), "PARTIAL")
		assert.NotContains(t, out.String(), "<src>")
	}
	fallback("exec /nonexistent/tool", "<src>")
	fallback("printf PARTIAL; exit 1", "<src>")
	var out bytes.Buffer
	require.NoError(t, stub(t, "cat").Render(markup.NewRenderContext(t.Context()), strings.NewReader("done"), &out))
	assert.Equal(t, "done", out.String(), "control: a successful tool gives its output and no notice")

	toolTimeout = 200 * time.Millisecond
	start := time.Now()
	fallback("printf PARTIAL; sleep 30", "<src>")
	assert.Less(t, time.Since(start), 3*time.Second)

	toolTimeout, maxToolOutput = 10*time.Second, 8
	fallback("printf PARTIALPARTIAL", "<src>")

	maxToolOutput, maxToolInput = 5<<20, 4
	fallback("echo PARTIAL", "<src>")

	maxToolInput, toolTimeout = 1<<20, 100*time.Millisecond
	toolSlots = make(chan struct{}, 1)
	toolSlots <- struct{}{}
	fallback("echo PARTIAL", "<src>")
}

func TestToolEnvironment(t *testing.T) {
	t.Setenv("SLITHUB_PROBE", "x")
	out, err := runTool(t.Context(), []string{"/usr/bin/env"}, nil)
	require.NoError(t, err)
	for _, want := range []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=/nonexistent"} {
		assert.Contains(t, string(out), want)
	}
	assert.NotContains(t, string(out), "SLITHUB_PROBE")
}

func TestToolCommands(t *testing.T) {
	require.Len(t, asciidocArgv, 9)
	assert.Equal(t, []string{"-S", "secure"}, asciidocArgv[1:3])
	assert.Equal(t, []string{"/usr/bin/python3", "-I", "-c", rstScript}, rstArgv)
	for _, want := range []string{
		`"file_insertion_enabled": False`, `"raw_enabled": False`, `"_disable_config": True`, `"halt_level": 4`, `"line_length_limit": 1048576`,
		"for directive in (images.Image, images.Figure):\n    directive.option_spec.pop(\"loading\", None)",
	} {
		assert.Contains(t, strings.ReplaceAll(rstScript, "\r\n", "\n"), want)
	}
	assert.Equal(t, 1048576, maxToolInput, "rst.py repeats this limit")
}

func TestToolSanitized(t *testing.T) {
	r := stub(t, `echo '<p onclick="a()">ok</p><script>b()</script><a href="javascript:c()">j</a><a href="data:text/html,d">d</a><a href="https://e.test/">s</a>'`)
	out := render(t, r, "x")
	for _, bad := range []string{"<script", "onclick", `href="javascript:`, `href="data:`} {
		assert.NotContains(t, out, bad)
	}
	assert.Contains(t, out, `href="https://e.test/"`)
}
