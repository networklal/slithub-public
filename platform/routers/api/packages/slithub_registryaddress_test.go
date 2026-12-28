// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-ADMIN-08-011

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gitea.dev/modules/slithub/contenthost"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNoUnwrappedRegistryAddress (contract S50b): every address a registry or a package page builds goes through a
// Registry function, so an upstream update cannot add a main-host address unseen.
func TestNoUnwrappedRegistryAddress(t *testing.T) {
	wrapped := regexp.MustCompile(`Registry(URL|Origin)\((setting\.AppURL|httplib\.GuessCurrent(App|Host)URL\(ctx\))\)|SlithubRegistryLink ctx\.AppFullLink`)
	bare := regexp.MustCompile(`setting\.AppURL|GuessCurrentAppURL|GuessCurrentHostURL|ctx\.AppFullLink`)
	seen := 0
	for _, root := range []string{".", "../../../services/packages", "../../../templates/package/content"} {
		require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(src), "\n") {
				seen += len(wrapped.FindAllString(line, -1))
				if strings.Contains(line, "_cargo-index.git") { // the Git address of a repository on the main host
					continue
				}
				assert.False(t, bare.MatchString(wrapped.ReplaceAllString(line, "")), "%s:%d", path, i+1)
			}
			return nil
		}))
	}
	assert.GreaterOrEqual(t, seen, 60, "the walk reads the three trees")
}

func TestRegistryPathsCoverEveryMount(t *testing.T) {
	src, err := os.ReadFile("../../init.go")
	require.NoError(t, err)
	mounts := regexp.MustCompile(`Mount\("([^"]+)", packages_router\.`).FindAllStringSubmatch(string(src), -1)
	require.Len(t, mounts, 2)
	for _, m := range mounts {
		assert.True(t, contenthost.IsRegistryPath(m[1]), m[1])
	}
}
