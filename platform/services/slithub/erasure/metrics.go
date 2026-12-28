// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import "github.com/prometheus/client_golang/prometheus"

// Runs counts finished erasures per outcome, complete or failed (contract C5 D17, S12).
var Runs = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "slithub_erasure_runs_total", Help: "Finished erasure runs per outcome (contract C5 4.4).",
}, []string{"outcome"})

func init() { prometheus.MustRegister(Runs) }
