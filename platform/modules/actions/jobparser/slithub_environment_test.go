// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package jobparser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnvironmentKeptInPayload(t *testing.T) {
	for name, src := range map[string]string{
		"scalar":   "on: push\njobs:\n  d:\n    environment: production\n    runs-on: x\n    steps:\n      - run: echo\n",
		"mapping":  "on: push\njobs:\n  d:\n    environment: {name: production, url: x}\n    runs-on: x\n    steps:\n      - run: echo\n",
		"matrix":   "on: push\njobs:\n  d:\n    environment: production\n    runs-on: x\n    strategy:\n      matrix:\n        v: [1, 2]\n    steps:\n      - run: echo\n",
		"deferred": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n  d:\n    needs: a\n    environment: production\n    runs-on: x\n    strategy:\n      matrix:\n        v: ${{ fromJSON(needs.a.outputs.v) }}\n    steps:\n      - run: echo\n",
	} {
		t.Run(name, func(t *testing.T) {
			workflows, err := Parse([]byte(src))
			require.NoError(t, err)
			found := 0
			for _, w := range workflows {
				id, job := w.Job()
				if id != "d" {
					continue
				}
				found++
				out, err := w.Marshal()
				require.NoError(t, err)
				assert.Contains(t, string(out), "environment:")
				assert.Contains(t, string(out), "production")
				assert.NotZero(t, job.Clone().RawEnvironment.Kind)
			}
			assert.Positive(t, found)
		})
	}
}
