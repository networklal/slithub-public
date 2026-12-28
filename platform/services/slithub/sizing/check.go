// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sizing

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
)

// iopsProbeFor is how long the IOPS probe writes (internal robustness constant, A-50, D8).
const iopsProbeFor = time.Second

// iopsCacheFor is how long a probe result is reused (internal robustness constant, A-50, D8).
const iopsCacheFor = 10 * time.Minute

// iopsBlock is the size of one probe write: 4 KiB (unit constant, D8).
const iopsBlock = 4 * 1024

// notMeasured marks a measurement that is missing (non-Linux build, unreadable source).
const notMeasured = -1

// Measurements are the host values the self check compares (D7); a negative value is "not measured".
type Measurements struct {
	CPU                   float64 // vCPU
	MemoryBytes, DiskFree float64
	IOPS                  float64
	IOPSAt                time.Time
}

// Row is one resource of the self check.
type Row struct {
	Resource, Measured, Minimum   string
	Below, NoMinimum, NotMeasured bool
}

// Report is the self check against the configured size (4.1).
type Report struct {
	Size    string
	Rows    []Row
	Below   bool
	Problem bool // Below, or a measurement is missing
	IOPSAt  time.Time
}

// Check compares the measured host with the configured size; a doer who is not a site administrator gets ErrNotFound.
func Check(_ context.Context, doer *user_model.User) (*Report, error) {
	if !isAdmin(doer) {
		return nil, ErrNotFound
	}
	size := registry.String(registry.KeyInstanceSize, registry.Scope{Kind: registry.ScopeInstance})
	return evaluate(size, measure(setting.AppDataPath)), nil
}

func row(resource, unit string, measured float64, minimum int64, scale float64) Row {
	r := Row{Resource: resource}
	if measured < 0 {
		r.NotMeasured, r.Measured = true, "not measured"
	} else {
		r.Measured = fmt.Sprintf("%.1f %s", measured/scale, unit)
	}
	if minimum == 0 {
		r.NoMinimum, r.Minimum = true, "none published"
		return r
	}
	r.Minimum = fmt.Sprintf("%d %s", minimum, unit)
	r.Below = !r.NotMeasured && measured/scale < float64(minimum)
	return r
}

// evaluate is the pure comparison of m with size (D5 to D7): a missing minimum never warns.
func evaluate(size string, m Measurements) *Report {
	s := SizeOf(size)
	rep := &Report{Size: s.Name, IOPSAt: m.IOPSAt}
	rep.Rows = []Row{
		row("cpu", "vCPU", m.CPU, s.CPU, 1),
		row("memory", "GB", m.MemoryBytes, s.MemoryGB, gb),
		row("disk", "GB", m.DiskFree, s.DataGB, gb),
		row("iops", "IOPS", m.IOPS, s.IOPS, 1),
	}
	for _, r := range rep.Rows {
		rep.Below = rep.Below || r.Below
		rep.Problem = rep.Problem || r.Below || r.NotMeasured
	}
	root := Row{Resource: "root", Measured: "not measured: the container image", NotMeasured: true, Minimum: "none published", NoMinimum: true}
	if s.RootGB > 0 {
		root.Minimum, root.NoMinimum = fmt.Sprintf("%d GB", s.RootGB), false
	}
	rep.Rows = append(rep.Rows, root)
	return rep
}

var iops struct {
	sync.Mutex
	value float64
	at    time.Time
}

// probeIOPS writes 4 KiB blocks with fsync to a temporary file in dir for iopsProbeFor and deletes it (D8); the result
// is cached for iopsCacheFor and one probe runs at a time.
func probeIOPS(dir string) (float64, time.Time) {
	iops.Lock()
	defer iops.Unlock()
	if !iops.at.IsZero() && time.Since(iops.at) < iopsCacheFor {
		return iops.value, iops.at
	}
	f, err := os.CreateTemp(dir, ".slithub-iops-*")
	if err != nil {
		return notMeasured, time.Time{}
	}
	defer os.Remove(f.Name())
	defer f.Close()
	block := make([]byte, iopsBlock)
	start := time.Now()
	ops := 0
	for time.Since(start) < iopsProbeFor {
		if _, err := f.Write(block); err != nil {
			return notMeasured, time.Time{}
		}
		if err := f.Sync(); err != nil {
			return notMeasured, time.Time{}
		}
		ops++
	}
	iops.value, iops.at = float64(ops)/time.Since(start).Seconds(), time.Now()
	return iops.value, iops.at
}
