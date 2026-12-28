// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// SearchOptions is EventSearchOptions with an inclusive time range.
type SearchOptions struct {
	audit_model.EventSearchOptions
	Since, Until timeutil.TimeStamp
}

func (opts *SearchOptions) ToConds() builder.Cond {
	return opts.EventSearchOptions.ToConds().
		And(builder.Gte{"timestamp_unix": opts.Since}).
		And(builder.Lte{"timestamp_unix": opts.Until})
}
