// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package refsearch builds the literal, case-insensitive name search of the branch list (contract W18-REPO03a D2,
// BR-REPO-03-001 Rule 3: a substring match with no query syntax).
package refsearch

import (
	"strings"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

const escapeChar = "!"

// Contains matches rows whose column holds keyword as a substring, ignoring case. "%", "_" and "!" in the keyword
// are plain characters. The pattern is bound as a parameter.
func Contains(column, keyword string) builder.Cond {
	// same lower-casing as db.BuildCaseInsensitiveLike: ASCII only on SQLite
	if setting.Database.Type.IsSQLite3() {
		keyword = util.ToLowerASCII(keyword)
	} else {
		keyword = strings.ToLower(keyword)
	}
	keyword = strings.NewReplacer(escapeChar, escapeChar+escapeChar, "%", escapeChar+"%", "_", escapeChar+"_").Replace(keyword)
	return builder.Expr("LOWER("+column+") LIKE ? ESCAPE '"+escapeChar+"'", "%"+keyword+"%")
}
