// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"
	"errors"
	"strconv"
	"strings"

	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/queue"
)

var branchQueue *queue.WorkerPoolQueue[string]

// pushQueue schedules a queue; a key already waiting is not added twice.
var pushQueue = func(key string) {
	if branchQueue == nil {
		return
	}
	if err := branchQueue.Push(key); err != nil && !errors.Is(err, queue.ErrAlreadyInQueue) {
		log.Error("merge queue: push %s: %v", key, err)
	}
}

func handle(keys ...string) []string {
	for _, key := range keys {
		id, branch, ok := strings.Cut(key, "/")
		repoID, err := strconv.ParseInt(id, 10, 64)
		if !ok || err != nil {
			log.Error("merge queue: bad key %q", key)
			continue
		}
		run(repoID, branch)
	}
	return nil
}

// Init starts the queue worker and resumes every queue with live entries.
func Init() error {
	ctx := graceful.GetManager().ShutdownContext()
	branchQueue = queue.CreateUniqueQueue(ctx, "slithub_merge_queue", handle)
	if branchQueue == nil {
		return errors.New("unable to create slithub_merge_queue queue")
	}
	go graceful.GetManager().RunWithCancel(branchQueue)
	return resume(ctx)
}

// resume resolves entries a stop left in merging, then schedules each queue once.
func resume(ctx context.Context) error {
	entries, err := mergequeue_model.AllLiveEntries(ctx)
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	for _, e := range entries {
		if e.State == mergequeue_model.StateMerging {
			repo, err := repo_model.GetRepositoryByID(ctx, e.RepoID)
			if err != nil {
				log.Error("merge queue: entry %d: %v", e.ID, err)
				continue
			}
			// one repository must not stop the start: Process resolves the entry again under the lock
			if err := resolveMerging(ctx, repo, e); err != nil {
				log.Error("merge queue: entry %d: %v", e.ID, err)
			}
		}
		keys[branchKey(e.RepoID, e.BaseBranch)] = true
	}
	for key := range keys {
		pushQueue(key)
	}
	return nil
}
