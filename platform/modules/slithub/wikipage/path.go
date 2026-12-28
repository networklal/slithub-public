// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package wikipage maps wiki page names to files of the wiki repository and changes its index (BR-COLLAB-03-005, -006, -010, -011).
package wikipage

import (
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
)

// Format is one page format with a fixed file extension.
type Format struct {
	Name, Ext, Label string
}

// formats holds the built-in page formats; the first webFormats of them are offered on the web form (006 Rule 1).
var formats = []Format{
	{"markdown", ".md", "Markdown"},
	{"rdoc", ".rdoc", "RDoc"},
	{"asciidoc", ".adoc", "AsciiDoc"},
	{"org", ".org", "Org"},
	{"rst", ".rst", "reStructuredText"},
}

const webFormats = 4

// WebFormats returns the formats of pages created on the web.
func WebFormats() []Format { return slices.Clone(formats[:webFormats]) }

// FormatOfExt returns the format of a file extension; an unknown extension names itself.
func FormatOfExt(ext string) Format {
	for _, f := range formats {
		if f.Ext == ext {
			return f
		}
	}
	name := strings.TrimPrefix(ext, ".")
	return Format{name, ext, name}
}

// ExtOfFormat returns the extension of a web format, or "" when the name is no web format.
func ExtOfFormat(name string) string {
	for _, f := range formats[:webFormats] {
		if f.Name == name {
			return f.Ext
		}
	}
	return ""
}

// PageExts returns every page extension in lookup order (RW-3): the built-in ones, then those of the
// configured external renderers that do not render into a frame.
func PageExts() []string {
	exts := []string{".md", ".adoc", ".org", ".rdoc", ".rst"}
	var external []string
	for _, r := range setting.ExternalMarkupRenderers {
		if r.RenderContentMode == setting.RenderContentModeIframe {
			continue
		}
		for _, pattern := range r.FilePatterns {
			ext := strings.ToLower(path.Ext(pattern))
			switch ext {
			case "", ".csv", ".tsv", ".ipynb", ".cast": // data viewers are no page formats (RW-2)
				continue
			}
			if !slices.Contains(exts, ext) && !slices.Contains(external, ext) {
				external = append(external, ext)
			}
		}
	}
	slices.Sort(external)
	return append(exts, external...)
}

// ErrReservedName reports a title that no page may be created or renamed to.
type ErrReservedName struct{ Title string }

func (e ErrReservedName) Error() string { return "wiki title is reserved: " + e.Title }

func hasDashMarker(s string) bool { return strings.HasSuffix(s, ".-") }

// unescapeSegment, escapeSegment, gitPathOf and webPathOf copy the rules of services/wiki, which a module cannot import.
func unescapeSegment(s string) (string, error) {
	if hasDashMarker(s) {
		s = strings.TrimSuffix(s, ".-")
	} else {
		s = strings.ReplaceAll(s, "-", " ")
	}
	unescaped, err := url.QueryUnescape(s)
	if err != nil {
		return s, err
	}
	return unescaped, nil
}

func escapeSegment(s string, hadDashMarker bool) string {
	if hadDashMarker || strings.Contains(s, "-") || strings.HasSuffix(s, ".md") {
		s += ".-"
	} else {
		s = strings.ReplaceAll(s, " ", "-")
	}
	return url.QueryEscape(s)
}

// gitPathOf is services/wiki.WebPathToGitPath.
func gitPathOf(webPath string) string {
	if strings.HasSuffix(webPath, ".md") {
		ret, _ := url.PathUnescape(webPath)
		return util.PathJoinRelX(ret)
	}
	a := strings.Split(webPath, "/")
	for i := range a {
		marker := hasDashMarker(a[i])
		a[i], _ = unescapeSegment(a[i])
		a[i] = escapeSegment(a[i], marker)
		a[i] = strings.ReplaceAll(a[i], "%20", " ")
		a[i] = strings.ReplaceAll(a[i], "+", " ")
	}
	return strings.Join(a, "/") + ".md"
}

// GitBase returns the git path of a web path without its extension.
func GitBase(webPath string) string { return strings.TrimSuffix(gitPathOf(webPath), ".md") }

// TrimExt returns a git path without its extension.
func TrimExt(gitPath string) string { return strings.TrimSuffix(gitPath, path.Ext(gitPath)) }

// webPathOf returns the web path of a page file, or false when the file name cannot be turned into one.
func webPathOf(gitPath string) (string, bool) {
	a := strings.Split(TrimExt(gitPath), "/")
	for i := range a {
		marker := hasDashMarker(a[i])
		s, err := unescapeSegment(a[i])
		if err != nil {
			return "", false
		}
		a[i] = escapeSegment(s, marker)
		if a[i] == "." || a[i] == ".." {
			return "", false // a browser removes the segment, so the address would open another page
		}
	}
	return strings.Join(a, "/"), true
}

// DisplayPath returns the full title of a web path, one segment at a time.
func DisplayPath(webPath string) string {
	a := strings.Split(webPath, "/")
	for i := range a {
		if i == len(a)-1 {
			if before, ok := strings.CutSuffix(a[i], ".md"); ok {
				a[i], _ = url.PathUnescape(before)
			}
		}
		a[i], _ = unescapeSegment(a[i])
	}
	return strings.Join(a, "/")
}

// TitleToWebPath turns a typed title into the web path of a new or renamed page; "/" separates directories (RW-5).
func TitleToWebPath(title string) (string, error) {
	title = strings.TrimSpace(title)
	var segments []string
	for segment := range strings.SplitSeq(title, "/") {
		if segment = strings.TrimSpace(segment); segment != "" {
			segments = append(segments, segment)
		}
	}
	for i, s := range segments {
		// "." covers "..", ".git" and ".slithub"; git~1 is the short name git's index refuses on NTFS
		reserved := strings.HasPrefix(s, ".") || strings.EqualFold(s, "git~1") ||
			s == "_pages" || s == "_new" || s == "_edit" || s == "raw" && (i > 0 || len(segments) > 1) ||
			i == 0 && s == "uploads" ||
			i == 0 && len(segments) > 1 && (s == "commit" || s == "blob_excerpt")
		if reserved {
			return "", ErrReservedName{Title: title}
		}
		segments[i] = escapeSegment(s, false)
	}
	if len(segments) == 0 {
		return "unnamed", nil
	}
	if len(segments) == 1 && segments[0] == "raw" {
		return "", ErrReservedName{Title: title}
	}
	return strings.Join(segments, "/"), nil
}

// RequestWebPath is the web path of a request path; "/" stays a separator.
func RequestWebPath(raw string) string { return util.PathJoinRelX(raw) }

var escapedSlash = strings.NewReplacer("%2F", "/", "%2f", "/")

// OtherSpelling writes every "/" as %2F, or every %2F as "/": flat legacy files and nested pages keep both addresses (RW-28).
func OtherSpelling(webPath string) string {
	if strings.Contains(webPath, "/") {
		return strings.ReplaceAll(webPath, "/", "%2F")
	}
	return util.PathJoinRelX(escapedSlash.Replace(webPath))
}

// maxAttachmentName is the longest file name common file systems hold.
const maxAttachmentName = 255

// CheckAttachmentName reports whether name may be stored in the upload directory of a page (RW-8).
func CheckAttachmentName(name string) bool {
	return name != "" && len(name) <= maxAttachmentName && !strings.HasPrefix(name, ".") &&
		!strings.ContainsFunc(name, func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) })
}

// UploadDir is the directory of the attachments of a page file.
func UploadDir(gitPath string) string { return "uploads/" + TrimExt(gitPath) }
