// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package userclass holds the e-mail exclusion of the external-by-default setting (contract S27, BR-IAM-04-025 #2).
package userclass

import (
	"regexp"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
)

// EmailExcluded reports whether the whole email matches [service] DEFAULT_USER_IS_RESTRICTED_EMAIL_EXCLUDE_REGEX
// (anchored, A-131 D-88: an operator writes .*@corp\.example). The pattern
// is compiled at each call (creation is rare); an invalid pattern logs an error and excludes nobody (D8).
func EmailExcluded(email string) bool {
	pattern := setting.Service.SlithubRestrictedEmailExcludeRegex
	if pattern == "" {
		return false
	}
	re, err := regexp.Compile("^(?:" + pattern + ")$")
	if err != nil {
		log.Error("[service] DEFAULT_USER_IS_RESTRICTED_EMAIL_EXCLUDE_REGEX invalid: %v", err)
		return false
	}
	return re.MatchString(email)
}

// CreationExcluded reports whether a new account leaves the external-by-default class: only an activated address
// counts (D-88), and an explicit restriction of the caller (restrictedSet) wins.
func CreationExcluded(email string, active, restrictedSet bool) bool {
	return !restrictedSet && active && EmailExcluded(email)
}
