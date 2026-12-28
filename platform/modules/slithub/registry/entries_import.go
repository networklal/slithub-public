// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry // slithub: BR-MIG-04-008

func init() {
	for _, e := range []*Entry{
		instanceLimit("placeholder.bulk_max_rows", "rows",
			"Most rows of one placeholder CSV upload or bulk reassignment call (BR-MIG-04-008).", 1000, 1, 100000),
		instanceLimit("import.private_email_report_max", "commits",
			"Most commits listed when an import is refused by the email-privacy push setting (BR-MIG-04-005).", 20, 1, 1000),
		instanceLimit("import.private_email_check_seconds", "seconds",
			"Most seconds of the pre-start clone that checks an import for private email addresses; on expiry the check moves into the import (BR-MIG-04-005).", 60, 5, 3600),
	} {
		e.AdminOnly = true
		register(e)
	}
}
