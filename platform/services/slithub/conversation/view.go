// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"context"
	"errors"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
)

// The activity view, stored per user (D8).
const (
	FilterAll      = "all"
	FilterComments = "comments"
	FilterHistory  = "history"
	SortOldest     = "oldest"
	SortNewest     = "newest"

	settingFilter = "slithub.activity_filter"
	settingSort   = "slithub.activity_sort"
)

// ErrUnknownView refuses a filter or sort value that does not exist.
var ErrUnknownView = errors.New("unknown activity view")

// Shows reports whether the filter keeps a timeline entry of the type (RC-12).
func Shows(filter string, t issues_model.CommentType) bool {
	comment := t == issues_model.CommentTypeComment || t == issues_model.CommentTypeCode || t == issues_model.CommentTypeReview
	switch filter {
	case FilterComments:
		return comment
	case FilterHistory:
		return !comment
	}
	return true
}

// ActivityView reads the user's filter and sort; a missing value is all and oldest first.
func ActivityView(ctx context.Context, uid int64) (filter, sort string, err error) {
	if filter, err = user_model.GetUserSetting(ctx, uid, settingFilter, FilterAll); err != nil {
		return FilterAll, SortOldest, err
	}
	if sort, err = user_model.GetUserSetting(ctx, uid, settingSort, SortOldest); err != nil {
		return FilterAll, SortOldest, err
	}
	return filter, sort, nil
}

// SetActivityView stores the values given; an empty one keeps the stored value. Nothing is stored when either is
// unknown or both are empty.
func SetActivityView(ctx context.Context, uid int64, filter, sort string) error {
	okFilter := filter == "" || filter == FilterAll || filter == FilterComments || filter == FilterHistory
	okSort := sort == "" || sort == SortOldest || sort == SortNewest
	if !okFilter || !okSort || filter == "" && sort == "" {
		return util.ErrorWrap(ErrUnknownView, "filter %q sort %q", filter, sort)
	}
	for key, value := range map[string]string{settingFilter: filter, settingSort: sort} {
		if value == "" {
			continue
		}
		if err := user_model.SetUserSetting(ctx, uid, key, value); err != nil {
			return err
		}
	}
	return nil
}
