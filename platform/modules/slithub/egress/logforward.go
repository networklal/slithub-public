// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"sync/atomic"
	"time"

	"gitea.dev/modules/log"

	"github.com/prometheus/client_golang/prometheus"
)

// DestLogForward is the log forwarding destination of the upstream conn writers (contract C5 4.3, D10).
const DestLogForward Destination = "logforward" // BR-ADMIN-07-004

// connRefusalLogEvery bounds the stderr refusal line to one per period (internal robustness constant, A-50).
const connRefusalLogEvery = time.Minute

// RefusedTotal counts refusals per destination and outcome (switch_off, policy_denied); no host in a label.
var RefusedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "slithub_egress_refused_total",
	Help: "Outbound calls refused by the egress helper, per destination and outcome (contract C5 4.4).",
}, []string{"dest", "outcome"})

// refusalLogf writes the rate-limited refusal line; never a logger, which would loop back into the writer.
var refusalLogf = log.FallbackErrorf

var lastRefusalLog atomic.Int64

func init() {
	All = append(All, DestLogForward)
	prometheus.MustRegister(RefusedTotal)
	log.SlithubConnDrop = DropConn
}

// ConnAllowed is the per-message check of a conn log writer (hook 4): nil while egress.logforward_enabled is on;
// off, it counts the refusal, writes at most one line per connRefusalLogEvery and returns ErrEgressOff.
func ConnAllowed(addr string) error {
	if DestLogForward.On() {
		return nil
	}
	RefusedTotal.WithLabelValues(string(DestLogForward), "switch_off").Inc()
	now, last := time.Now().UnixNano(), lastRefusalLog.Load()
	if now-last >= int64(connRefusalLogEvery) && lastRefusalLog.CompareAndSwap(last, now) {
		refusalLogf("log forwarding to %s refused: egress.logforward_enabled is off", bareHost(addr))
	}
	return ErrEgressOff
}

// DropConn is the conn writer hook (hook 4): false while ConnAllowed passes; otherwise it closes the connection
// (the writer dials anew on the next allowed message) and reports the message as dropped.
func DropConn(addr string, closeConn func() error) bool {
	if ConnAllowed(addr) == nil {
		return false
	}
	_ = closeConn()
	return true
}
