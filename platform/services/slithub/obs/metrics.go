// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import "github.com/prometheus/client_golang/prometheus"

// Metrics of C5 4.4; no label carries a user, path, address or host.
var (
	RequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "slithub_requests_total", Help: "HTTP requests per stream and status class (contract C5 4.4).",
	}, []string{"stream", "class"})
	AuditChainOK = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "slithub_audit_chain_ok", Help: "1 while the last audit chain verification found no break (contract C5 4.4).",
	})
	AlertsFiring = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "slithub_alerts_firing", Help: "1 while an alert rule is firing (contract C5 4.4).",
	}, []string{"rule"})
	QueueItems = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "slithub_queue_items", Help: "Items waiting in each background queue (contract C5 D26).",
	}, []string{"queue"})
)

func init() {
	AuditChainOK.Set(1)
	prometheus.MustRegister(RequestsTotal, AuditChainOK, AlertsFiring, QueueItems)
}
