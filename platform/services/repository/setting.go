// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"slices"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/log"
	actions_service "gitea.dev/services/actions"
	slithub_audit "gitea.dev/services/slithub/audit" // slithub: BR-GOV-02-001
)

// UpdateRepositoryUnits updates a repository's units
func UpdateRepositoryUnits(ctx context.Context, repo *repo_model.Repository, units []repo_model.RepoUnit, deleteUnitTypes []unit.Type) (err error) {
	disableActions := slices.Contains(deleteUnitTypes, unit.TypeActions)

	err = slithub_audit.ChangeUnits(ctx, repo, func(ctx context.Context) error { // slithub: BR-GOV-02-001
		return updateRepositoryUnits(ctx, repo, units, deleteUnitTypes) // slithub: BR-GOV-02-001
	}) // slithub: BR-GOV-02-001
	if err != nil { // slithub: BR-GOV-02-001
		return err // slithub: BR-GOV-02-001
	} // slithub: BR-GOV-02-001

	// only disabling stops in-progress schedule runs // slithub: BR-GOV-02-001
	if disableActions { // slithub: BR-GOV-02-001
		if err := actions_service.CleanRepoScheduleTasks(ctx, repo); err != nil { // slithub: BR-GOV-02-001
			log.Error("CleanRepoScheduleTasks: %v", err) // slithub: BR-GOV-02-001
		} // slithub: BR-GOV-02-001
	} // slithub: BR-GOV-02-001
	return nil // slithub: BR-GOV-02-001
} // slithub: BR-GOV-02-001

// updateRepositoryUnits writes the units inside the caller's transaction, without an audit event. // slithub: BR-GOV-02-001
func updateRepositoryUnits(ctx context.Context, repo *repo_model.Repository, units []repo_model.RepoUnit, deleteUnitTypes []unit.Type) (err error) { // slithub: BR-GOV-02-001
	// Delete existing settings of units before adding again // slithub: BR-GOV-02-001
	for _, u := range units { // slithub: BR-GOV-02-001
		deleteUnitTypes = append(deleteUnitTypes, u.Type) // slithub: BR-GOV-02-001
	} // slithub: BR-GOV-02-001

	for _, u := range units { // slithub: BR-GOV-02-001
		if u.Type == unit.TypeActions { // slithub: BR-GOV-02-001
			if err := actions_model.DeleteScheduleTaskByRepo(ctx, repo.ID); err != nil { // slithub: BR-GOV-02-001
				log.Error("DeleteScheduleTaskByRepo: %v", err) // slithub: BR-GOV-02-001
			} // slithub: BR-GOV-02-001
			if err := actions_service.DetectAndHandleSchedules(ctx, repo); err != nil { // slithub: BR-GOV-02-001
				log.Error("DetectAndHandleSchedules: %v", err) // slithub: BR-GOV-02-001
			}
			break // slithub: BR-GOV-02-001
		}
	} // slithub: BR-GOV-02-001

	if _, err = db.GetEngine(ctx).Where("repo_id = ?", repo.ID).In("type", deleteUnitTypes).Delete(new(repo_model.RepoUnit)); err != nil { // slithub: BR-GOV-02-001
		return err // slithub: BR-GOV-02-001
	}

	if len(units) > 0 { // slithub: BR-GOV-02-001
		if err = db.Insert(ctx, units); err != nil { // slithub: BR-GOV-02-001
			return err // slithub: BR-GOV-02-001
		}
	}
	return nil // slithub: BR-GOV-02-001
}
