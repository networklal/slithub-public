// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conflict

import (
	"context"
	"strconv"
	"strings"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
)

// Steps are the command-line steps: those before and after the files are edited.
type Steps struct{ Before, After string }

// cliSteps builds the steps of pr; pr.HeadRepo must be loaded.
func cliSteps(ctx context.Context, pr *issues_model.PullRequest, files []string) Steps {
	remote := setting.Config().Repository.GitGuideRemoteName.Value(ctx)
	a := pr.GetInstructionsCliArgs()
	before := []string{"git fetch " + remote}
	push := "git push " + remote + " " + a.LocalBranchArg
	switch {
	case pr.Flow == issues_model.PullRequestFlowAGit:
		before = append(before, "git fetch -u "+remote+" refs/pull/"+strconv.FormatInt(pr.Index, 10)+"/head:"+a.LocalBranchArg)
		push = "git push " + remote + " " + util.ShellEscape("HEAD:refs/for/"+pr.BaseBranch+"/"+pr.HeadBranch)
	case pr.HeadRepo != nil && pr.HeadRepoID != pr.BaseRepoID:
		url := pr.HeadRepo.HTMLURL(ctx)
		before = append(before, "git fetch -u "+url+" "+a.HeadBranchArg+":"+a.LocalBranchArg)
		push = "git push " + url + " " + a.LocalBranchArg + ":" + a.HeadBranchArg
	}
	before = append(before, "git checkout "+a.LocalBranchArg, "git merge "+remote+"/"+a.BaseBranchArg)

	after := make([]string, 0, len(files)+3)
	for _, f := range files {
		if strings.HasPrefix(f, "-") {
			f = "./" + f // not an option of git add
		}
		after = append(after, "git add "+util.ShellEscape(f))
	}
	if len(files) == 0 {
		after = append(after, "git add -A")
	}
	after = append(after, "git commit", push)
	return Steps{Before: strings.Join(before, "\n"), After: strings.Join(after, "\n")}
}
