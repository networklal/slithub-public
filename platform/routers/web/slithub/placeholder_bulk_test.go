// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-MIG-04-008

import (
	"bytes"
	"io"
	"mime/multipart"
	"strings"
	"testing"

	"gitea.dev/services/contexttest"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportPlaceholdersCSVLimits(t *testing.T) {
	read := func(cell string) error {
		body := &bytes.Buffer{}
		w := multipart.NewWriter(body)
		if cell != "" {
			part, err := w.CreateFormFile("file", "x.csv")
			require.NoError(t, err)
			_, err = io.WriteString(part, "placeholder_id,target_user\n1,"+cell+"\n")
			require.NoError(t, err)
		}
		require.NoError(t, w.Close())
		ctx, _ := contexttest.MockContext(t, "POST /org3/settings/placeholders/import")
		ctx.Req.Body = io.NopCloser(body)
		ctx.Req.Header.Set("Content-Type", w.FormDataContentType())
		_, err := readUpload(ctx)
		return err
	}
	assert.ErrorIs(t, read(strings.Repeat("x", int(slithub_placeholder.MaxUploadBytes()))), slithub_placeholder.ErrTooLarge)
	assert.ErrorIs(t, read(""), slithub_placeholder.ErrNoFile)
	assert.NoError(t, read("someone"))
}
