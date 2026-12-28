// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages

import (
	"net/http"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

func TestParseAuthorizationRequestMalformedDoesNotLogValue(t *testing.T) {
	const marker = "slithub-synthetic-noncredential-marker"
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter(marker).StopMark("split token failed")

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", marker)
	meta, err := ParseAuthorizationRequest(req)
	assert.Nil(t, meta)
	assert.EqualError(t, err, "split token failed")

	filtered, stopped := lc.Check(2 * time.Second)
	assert.True(t, stopped)
	assert.False(t, filtered[0])
}
