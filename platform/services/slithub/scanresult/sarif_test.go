// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scanresult

import (
	"strings"
	"testing"

	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func doc(runs ...string) string {
	return `{"version":"2.1.0","runs":[` + strings.Join(runs, ",") + `]}`
}

func run(tool, rules string, results ...string) string {
	return `{"tool":{"driver":{"name":"` + tool + `","rules":[` + rules + `]}},"results":[` + strings.Join(results, ",") + `]}`
}

func result(fields, uri, region string) string {
	if region != "" {
		region = `,"region":{` + region + `}`
	}
	return `{` + fields + `,"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}` + region + `}}]}`
}

func TestParse(t *testing.T) {
	ok := run("t", "")
	for body, want := range map[string]string{
		`this is not json`:            "rule json",
		"{\"version\":\"2.1.0\xff\"}": "rule json",
		doc(run("t", "", result(`"ruleId":"r"`, "a", `"startLine":1.5`))):  "rule json",
		doc(run("t", "", result(`"ruleId":"r"`, "a", `"startLine":1e30`))): "rule json",
		`{"version":"2.0.0","runs":[` + ok + `]}`:                          "rule version",
		`{"version":"2.1.0"}`:  "runs: rule required",
		doc():                  "runs: rule required",
		doc(run("", "")):       "tool.driver.name",
		doc(run(`\u0000`, "")): "tool.driver.name",
		doc(strings.Split(strings.Repeat(ok+"\n", 21), "\n")[:21]...): "rule max_runs",
	} {
		_, _, _, err := parse([]byte(body))
		require.ErrorIs(t, err, util.ErrUnprocessableContent, body)
		assert.Contains(t, err.Error(), want, body)
	}
	_, _, _, err := parse([]byte(doc(strings.Split(strings.Repeat(ok+"\n", 20), "\n")[:20]...)))
	require.NoError(t, err)

	rules := `{"id":"r0","shortDescription":{"text":"short0"},"fullDescription":{"text":"full0"},"defaultConfiguration":{"level":"error"}},` +
		`{"id":"r1","shortDescription":{"text":"short1"}},{"id":"r2"}`
	for _, c := range []struct{ fields, id, level, message, description string }{
		{`"ruleId":"r0","message":{"text":"m"}`, "r0", "error", "m", "full0"},
		{`"rule":{"id":"r1"}`, "r1", "warning", "short1", "short1"},
		{`"ruleIndex":2,"level":"none"`, "r2", "note", "r2", ""},
		{`"ruleId":"r0","ruleIndex":1,"level":"loud"`, "r0", "warning", "short0", "full0"},
		{`"ruleId":"x","ruleIndex":1,"level":"note"`, "x", "note", "short1", "short1"},
		{`"ruleId":"x","ruleIndex":99`, "x", "warning", "x", ""},
	} {
		_, found, skipped, err := parse([]byte(doc(run("t", rules, result(c.fields, "a.js", `"startLine":1`)))))
		require.NoError(t, err)
		require.Len(t, found, 1, c.fields)
		assert.Zero(t, skipped)
		f := found[0]
		assert.Equal(t, []string{c.id, c.level, c.message, c.description}, []string{f.RuleID, f.Level, f.Message, f.Description}, c.fields)
	}

	for region, want := range map[string][2]int{
		"":                          {0, 0},
		`"endLine":4`:               {0, 0},
		`"startLine":0`:             {0, 0},
		`"startLine":5,"endLine":2`: {5, 5},
		`"startLine":2,"endLine":5`: {2, 5},
		`"startLine":2147483647,"endLine":2147483647`: {2147483647, 2147483647},
	} {
		_, found, _, err := parse([]byte(doc(run("t", "", result(`"ruleId":"r"`, "a", region)))))
		require.NoError(t, err)
		require.Len(t, found, 1, region)
		assert.Equal(t, want, [2]int{found[0].StartLine, found[0].EndLine}, region)
	}

	at := func(uri string) string { return result(`"ruleId":"r"`, uri, "") }
	line := func(region string) string { return result(`"ruleId":"r"`, "a", region) }
	skips := []string{
		`{"ruleId":"r"}`, `{"ruleId":"r","locations":[{}]}`, result(`"level":"note"`, "a", ""), result(`"ruleId":"\u0000"`, "a", ""),
		at("file:///etc/hosts"), at("C:/x"), at(""), at("./"), at(".//x"), at("/x"), at("../x"), at("a/../x"), at("%2e%2e/x"),
		at("a%00b.js"), at("a%ff.js"), at("a%zz.js"), at(strings.Repeat("a", maxText+1)),
		line(`"startLine":2147483648`), line(`"startLine":3000000000`), line(`"startLine":-1`), line(`"startLine":1,"endLine":-1`),
		line(`"startLine":1,"endLine":2147483648`),
		result(`"ruleId":"r","kind":"pass"`, "a", ""), result(`"ruleId":"r","kind":"notApplicable"`, "a", ""), result(`"ruleId":"r","kind":"informational"`, "a", ""),
	}
	_, found, skipped, err := parse([]byte(doc(run("t", "", skips...))))
	require.NoError(t, err)
	assert.Empty(t, found)
	assert.Equal(t, len(skips), skipped)

	_, found, _, err = parse([]byte(doc(run("t", "", at("a%20b.js"), at("./a.js")))))
	require.NoError(t, err)
	assert.Equal(t, []string{"a b.js", "a.js"}, []string{found[0].Path, found[1].Path})

	long := strings.Repeat("é", maxText+1)
	tools, found, _, err := parse([]byte(doc(
		run(strings.Repeat("é", 300), "", result(`"ruleId":"`+long+`","message":{"text":"`+long+`"}`, "a", "")),
		run(strings.Repeat("é", 256), ""),
		run(`a\u0000b`, "", result(`"ruleId":"r\u0000","message":{"text":"m\u0000"}`, "a", "")),
		run("ab", ""), run("quiet", ""),
	)))
	require.NoError(t, err)
	assert.Equal(t, []string{strings.Repeat("é", 255), "ab", "quiet"}, tools)
	assert.Equal(t, strings.Repeat("é", 255), found[0].RuleID)
	assert.Equal(t, strings.Repeat("é", maxText), found[0].Message)
	assert.Equal(t, []string{"ab", "r", "m"}, []string{found[1].Tool, found[1].RuleID, found[1].Message})
}
