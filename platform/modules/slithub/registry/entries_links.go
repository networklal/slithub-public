// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// KeyLinksCompany holds the named links to other company systems of one level (contract W18-PLANS01b).
const KeyLinksCompany = "links.company"

// Bounds of links.company. No requirement row or operator sets them (A-50). They are not registry limits: Check runs
// again at every load, so a lowered limit would make stored links vanish.
const (
	companyLinksMax    = 20  // links per level
	companyLinkNameMax = 50  // characters
	companyLinkURLMax  = 512 // bytes
)

// CompanyLink is one named link.
type CompanyLink struct{ Name, URL string }

func init() {
	register(&Entry{
		Key: KeyLinksCompany, Kind: KindValue, Type: TypeString, Unit: "links",
		Description: "Links to other company systems shown on the pages of this level, one per line: name, space, http or https URL.",
		Default:     func() any { return "" },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo},
		Copied:      true, // repository administrators write it and no upper row cascades; not lockable for the same reason
		Check:       checkCompanyLinks,
	})
}

// parseCompanyLinks reads one "<name> <url>" per line; errors name the line and never repeat the input.
func parseCompanyLinks(text string) ([]CompanyLink, error) {
	// bounds the stored text: skipped lines and trimmed spaces count against no other bound
	if len(text) > companyLinksMax*(utf8.UTFMax*companyLinkNameMax+companyLinkURLMax+2) {
		return nil, fmt.Errorf("rule link_count: the text is too long for %d links", companyLinksMax)
	}
	var links []CompanyLink
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(links) == companyLinksMax {
			return nil, fmt.Errorf("rule link_count: at most %d links", companyLinksMax)
		}
		cut := strings.LastIndexByte(line, ' ') // a URL holds no space
		name, address := "", line[cut+1:]
		if cut > 0 {
			name = strings.TrimSpace(line[:cut])
		}
		u, err := url.Parse(address)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || len(address) > companyLinkURLMax {
			return nil, fmt.Errorf("rule link_url: line %d: an absolute http or https URL of at most %d bytes without user name or password is needed", i+1, companyLinkURLMax)
		}
		if name == "" || utf8.RuneCountInString(name) > companyLinkNameMax || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsGraphic(r) }) {
			return nil, fmt.Errorf("rule link_name: line %d: a name of 1 to %d printable characters is needed", i+1, companyLinkNameMax)
		}
		links = append(links, CompanyLink{Name: name, URL: address})
	}
	return links, nil
}

func checkCompanyLinks(v any) error {
	_, err := parseCompanyLinks(v.(string))
	return err
}

// CompanyLinks gives the links of the level itself (kind instance, org or repo), from the cache; no SQL.
func CompanyLinks(kind string, id int64) []CompanyLink {
	s := Scope{Kind: ScopeKind(kind), ID: id}
	if s.Kind == ScopeOrg {
		s.OrgID = id
	}
	text, _ := Resolve(KeyLinksCompany, s).Value.(string)
	links, _ := parseCompanyLinks(text) // a stored row passed Check when it was loaded
	return links
}
