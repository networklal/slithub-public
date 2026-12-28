// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package lightmarkup renders the wiki page formats the platform has no upstream renderer for (BR-COLLAB-03-006).
// Its renderers are never registered, so repository files and READMEs keep upstream behaviour.
package lightmarkup

import (
	"html"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gitea.dev/modules/markup"
	"gitea.dev/modules/setting"
)

// ForExt returns the renderer of a page extension, or nil.
func ForExt(ext string) markup.Renderer {
	switch ext {
	case ".rdoc":
		return rdocRenderer{}
	case ".adoc":
		return toolRenderer{name: "slithub-asciidoc", ext: ext, argv: &asciidocArgv}
	case ".rst":
		return toolRenderer{name: "slithub-rst", ext: ext, argv: &rstArgv}
	}
	return nil
}

// rdocRenderer renders a subset of RDoc; every text is escaped here and the default sanitizer applies.
type rdocRenderer struct{}

func (rdocRenderer) Name() string                                  { return "slithub-rdoc" }
func (rdocRenderer) FileNamePatterns() []string                    { return []string{"*.rdoc"} }
func (rdocRenderer) SanitizerRules() []setting.MarkupSanitizerRule { return nil }
func (rdocRenderer) NeedPostProcess() bool                         { return true }

func (rdocRenderer) Render(_ *markup.RenderContext, input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(input)
	if err != nil {
		return err
	}
	_, err = io.WriteString(output, renderRDoc(string(data)))
	return err
}

var (
	rdocHeading = regexp.MustCompile(`^(={1,6})[ \t]+(.*)$`)
	rdocItem    = regexp.MustCompile(`^(?:([*-])|\d+\.)[ \t]+(.*)$`)
	// {text}[url], a bare URL, *strong*, _emphasis_ and +code+; no class holds its own opener, so matching stays linear
	rdocInline = regexp.MustCompile(`\{([^{}\[\]\n]+)\}\[([^\[\]\s]+)\]|(https?://[^\s<>"'\[\]{}]+)|\*([^*\n]+)\*|_([^_\n]+)_|\+([^+\n]+)\+`)
)

func renderRDoc(source string) string {
	var out, paragraph, pre strings.Builder
	list := ""
	flushParagraph := func() {
		if paragraph.Len() > 0 {
			out.WriteString("<p>" + inline(paragraph.String()) + "</p>\n")
			paragraph.Reset()
		}
	}
	closeList := func() {
		if list != "" {
			out.WriteString("</" + list + ">\n")
			list = ""
		}
	}
	flushPre := func() {
		if pre.Len() > 0 {
			out.WriteString("<pre><code>" + html.EscapeString(strings.TrimRight(pre.String(), "\n")) + "</code></pre>\n")
			pre.Reset()
		}
	}
	afterParagraph := false
	for line := range strings.SplitSeq(strings.ReplaceAll(source, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "  ") && strings.TrimSpace(line) != "" && (pre.Len() > 0 || afterParagraph) {
			flushParagraph()
			closeList()
			pre.WriteString(line[2:] + "\n")
			continue
		}
		flushPre()
		if m := rdocHeading.FindStringSubmatch(line); m != nil {
			flushParagraph()
			closeList()
			level := strconv.Itoa(len(m[1]))
			out.WriteString("<h" + level + ">" + inline(m[2]) + "</h" + level + ">\n")
			afterParagraph = false
		} else if m := rdocItem.FindStringSubmatch(line); m != nil {
			flushParagraph()
			tag := "ul"
			if m[1] == "" {
				tag = "ol"
			}
			if list != tag {
				closeList()
				list = tag
				out.WriteString("<" + tag + ">\n")
			}
			out.WriteString("<li>" + inline(m[2]) + "</li>\n")
			afterParagraph = false
		} else if strings.TrimSpace(line) == "" {
			flushParagraph()
			closeList()
		} else {
			closeList()
			if paragraph.Len() > 0 {
				paragraph.WriteByte('\n')
			}
			paragraph.WriteString(line)
			afterParagraph = true
		}
	}
	flushParagraph()
	flushPre()
	closeList()
	return out.String()
}

func isWord(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

// link writes an anchor for http, https, mailto and relative targets, and the source text for any other.
func link(text, target, source string) string {
	u, err := url.Parse(target)
	if err != nil {
		return html.EscapeString(source)
	}
	switch strings.ToLower(u.Scheme) {
	case "", "http", "https", "mailto":
		return `<a href="` + html.EscapeString(target) + `">` + html.EscapeString(text) + `</a>`
	}
	return html.EscapeString(source)
}

func inline(s string) string {
	var out strings.Builder
	last := 0
	for _, m := range rdocInline.FindAllStringSubmatchIndex(s, -1) {
		out.WriteString(html.EscapeString(s[last:m[0]]))
		last = m[1]
		group := func(i int) string { return s[m[2*i]:m[2*i+1]] }
		whole := s[m[0]:m[1]]
		switch {
		case m[2] >= 0:
			out.WriteString(link(group(1), group(2), whole))
		case m[6] >= 0:
			out.WriteString(link(whole, whole, whole))
		default:
			before, _ := utf8.DecodeLastRuneInString(s[:m[0]])
			after, _ := utf8.DecodeRuneInString(s[m[1]:])
			if isWord(before) || isWord(after) { // snake_case and 2*3*4 are no markup
				out.WriteString(html.EscapeString(whole))
				continue
			}
			tag, i := "strong", 4
			if m[10] >= 0 {
				tag, i = "em", 5
			} else if m[12] >= 0 {
				tag, i = "code", 6
			}
			out.WriteString("<" + tag + ">" + html.EscapeString(group(i)) + "</" + tag + ">")
		}
	}
	out.WriteString(html.EscapeString(s[last:]))
	return out.String()
}
