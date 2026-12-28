// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package markup

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/net/html"
)

func TestStripScripts(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain", `<script>a</script>`, ``},
		{"case and attributes", `x<SCRIPT type="t">a</SCRIPT>y`, `xy`},
		{"spaced end tag", `<script src="u"></script >`, ``},
		{"unclosed", `<script>a<p>b`, ``},
		{"self closing still opens raw text", `<script/>a`, ``},
		{"unfinished tag", `a<script src="x`, `a`},
		{"unfinished longer name", `a<scriptx`, `a<scriptx`},
		{"escaped text", `&lt;script&gt;a&lt;/script&gt;`, `&lt;script&gt;a&lt;/script&gt;`},
		{"longer names", `<scripts><scriptx>`, `<scripts><scriptx>`},
		{"noscript", `<noscript>x</noscript>`, `<noscript>x</noscript>`},
		{"text between scripts", `<script>a</script>mid<script>b</script>`, `mid`},
		{"comment", `<!-- <script> -->after<p>x</p>`, `<!-- <script> -->after<p>x</p>`},
		{"attribute value", `<a title="<script>">t</a>after`, `<a title="<script>">t</a>after`},
		{"other raw text element", `<textarea><script>t</script></textarea>`, `<textarea><script>t</script></textarea>`},
		{"nul is removed first", "<scr\x00ipt>a</script>b", `b`},
		{"removal joins a new tag", `<<script></script>script>a`, ``},
		{"code block", `<pre><code class="chroma"><span class="k">func</span> &lt;script&gt;</code></pre><p a="b">c &amp; d</p>`, `<pre><code class="chroma"><span class="k">func</span> &lt;script&gt;</code></pre><p a="b">c &amp; d</p>`},
	} {
		assert.Equal(t, c.want, string(StripScripts([]byte(c.in))), c.name)
	}

	out := StripScripts([]byte(`<scr<script></script>ipt>`))
	z := html.NewTokenizer(bytes.NewReader(out)) // the "<scr<script>" tag is named "scr<script": no script element
	for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken {
			name, _ := z.TagName()
			assert.NotEqual(t, "script", string(name))
		}
	}
	assert.Equal(t, string(out), string(StripScripts(out)))
}

// the pass cap: a pass that still changes the output at the limit escapes what is left
func TestStripScriptsCap(t *testing.T) {
	old := maxStripPasses
	maxStripPasses = 1
	defer func() { maxStripPasses = old }()
	assert.Equal(t, `&lt;script>a`, string(StripScripts([]byte(`<<script></script>script>a`))))
}
