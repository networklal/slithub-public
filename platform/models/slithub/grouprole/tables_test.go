// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package grouprole_test registers the upstream team and org_user tables in the test database. grouprole may not
// import models/organization (F5 D1), an external test package may, without a cycle.
package grouprole_test

import _ "gitea.dev/models/organization" // registers team, team_user, team_unit, org_user
