// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-053

import "regexp"

var validSHA = regexp.MustCompile(`^[0-9a-f]{4,64}$`)

// ErrBadSHA is returned for a {sha} path value that is not a commit ID (4 to 64 lower-case hexadecimal characters).
type ErrBadSHA struct{}

func (ErrBadSHA) Error() string { return "sha must be a commit ID" }

// ValidSHA reports whether s may reach git as a commit ID (SEC-31).
func ValidSHA(s string) bool { return validSHA.MatchString(s) }
