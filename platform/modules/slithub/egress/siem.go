// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

// DestSIEM is the audit stream receiver destination (contract S9 section 3, C4 D11); declared here so egress.go stays X5's.
const DestSIEM Destination = "siem" // BR-GOV-02-021

func init() { All = append(All, DestSIEM) }
