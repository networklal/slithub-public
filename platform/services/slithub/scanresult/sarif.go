// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scanresult

import (
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	model "gitea.dev/models/slithub/scanfinding"
	"gitea.dev/modules/json"
	"gitea.dev/modules/util"
)

const (
	// maxRuns bounds the runs of one file: the reference value of BR-SECSCAN-01-030, whose setting is phase 3 (A-50).
	maxRuns = 20
	// maxText bounds the runes of a stored message, description or path: a storage bound no operator sets (A-50).
	maxText = 4000
	// maxName is the width of the tool and rule ID columns.
	maxName = 255
)

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string    `json:"id"`
	ShortDescription     sarifText `json:"shortDescription"`
	FullDescription      sarifText `json:"fullDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

type sarifResult struct {
	RuleID string `json:"ruleId"`
	Rule   struct {
		ID string `json:"id"`
	} `json:"rule"`
	RuleIndex *int64    `json:"ruleIndex"`
	Level     string    `json:"level"`
	Kind      string    `json:"kind"`
	Message   sarifText `json:"message"`
	Locations []struct {
		PhysicalLocation *struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int64 `json:"startLine"`
				EndLine   int64 `json:"endLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

type sarifLog struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string      `json:"name"`
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	} `json:"runs"`
}

// refused is a 422 with a text that names the rule and never repeats file content.
func refused(text string) error { return util.ErrorWrap(util.ErrUnprocessableContent, "%s", text) }

// clean removes U+0000 (PostgreSQL refuses it) and cuts to max runes.
func clean(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

type rule struct{ id, level, short, full string }

var schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// filePath turns an artifact URI into a path inside the repository; false means the result is skipped.
func filePath(uri string) (string, bool) {
	if schemeRe.MatchString(uri) {
		return "", false
	}
	p, err := url.PathUnescape(uri)
	if err != nil {
		return "", false
	}
	p = strings.TrimPrefix(p, "./")
	if p == "" || !utf8.ValidString(p) || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "/") ||
		slices.Contains(strings.Split(p, "/"), "..") || utf8.RuneCountInString(p) > maxText {
		return "", false
	}
	return p, true
}

// parse reads a SARIF 2.1.0 file: the tools of its runs, the findings to store and the number of results skipped.
func parse(body []byte) (tools []string, findings []*model.Finding, skipped int, err error) {
	var doc sarifLog
	if !utf8.Valid(body) || json.Unmarshal(body, &doc) != nil {
		return nil, nil, 0, refused("sarif: rule json: the file is not valid JSON or a value has the wrong type")
	}
	if doc.Version != "2.1.0" {
		return nil, nil, 0, refused("version: rule version: only SARIF 2.1.0 is accepted")
	}
	if len(doc.Runs) == 0 {
		return nil, nil, 0, refused("runs: rule required")
	}
	if len(doc.Runs) > maxRuns {
		return nil, nil, 0, refused("runs: rule max_runs: at most 20 runs in one file")
	}
	for _, run := range doc.Runs {
		tool := clean(run.Tool.Driver.Name, maxName)
		if tool == "" {
			return nil, nil, 0, refused("runs: rule required: tool.driver.name")
		}
		if !slices.Contains(tools, tool) {
			tools = append(tools, tool)
		}
		// rule texts are cleaned once per rule: many results may point at one large rule
		rules := make([]*rule, len(run.Tool.Driver.Rules))
		byID := make(map[string]*rule, len(rules))
		for i, r := range run.Tool.Driver.Rules {
			rules[i] = &rule{clean(r.ID, maxName), r.DefaultConfiguration.Level, clean(r.ShortDescription.Text, maxText), clean(r.FullDescription.Text, maxText)}
			if _, ok := byID[r.ID]; !ok && r.ID != "" {
				byID[r.ID] = rules[i]
			}
		}
		for _, res := range run.Results {
			id := util.IfZero(res.RuleID, res.Rule.ID)
			found := byID[id]
			if found == nil && res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < int64(len(rules)) {
				found = rules[*res.RuleIndex]
			}
			var r rule
			if found != nil {
				r = *found
			}
			id = util.IfZero(clean(id, maxName), r.id)
			if id == "" || len(res.Locations) == 0 || res.Locations[0].PhysicalLocation == nil ||
				res.Kind == "pass" || res.Kind == "notApplicable" || res.Kind == "informational" {
				skipped++
				continue
			}
			loc := res.Locations[0].PhysicalLocation
			start, end := loc.Region.StartLine, loc.Region.EndLine
			path, ok := filePath(loc.ArtifactLocation.URI)
			if !ok || start < 0 || start > math.MaxInt32 || end < 0 || end > math.MaxInt32 {
				skipped++
				continue
			}
			if start == 0 {
				end = 0
			} else if end < start {
				end = start
			}
			level := util.IfZero(util.IfZero(res.Level, r.level), "warning")
			switch level {
			case "error", "warning", "note":
			case "none":
				level = "note"
			default:
				level = "warning"
			}
			findings = append(findings, &model.Finding{
				Tool: tool, RuleID: id, Level: level, Path: path, StartLine: int(start), EndLine: int(end),
				Message:     util.IfZero(util.IfZero(clean(res.Message.Text, maxText), r.short), id),
				Description: util.IfZero(r.full, r.short),
			})
		}
	}
	return tools, findings, skipped, nil
}
