// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build linux

package sizing

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// kib is one KiB in bytes (unit constant; /proc/meminfo counts kB).
const kib = 1024

// cgroup v2 files (D7); cgroup v1 is not read.
var (
	cpuMaxFile    = "/sys/fs/cgroup/cpu.max"
	memoryMaxFile = "/sys/fs/cgroup/memory.max"
	meminfoFile   = "/proc/meminfo"
)

func measure(dataPath string) Measurements {
	m := Measurements{CPU: float64(runtime.NumCPU()), MemoryBytes: notMeasured, DiskFree: notMeasured}
	if b, err := os.ReadFile(cpuMaxFile); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 {
			q, e1 := strconv.ParseFloat(f[0], 64)
			p, e2 := strconv.ParseFloat(f[1], 64)
			if e1 == nil && e2 == nil && p > 0 {
				m.CPU = q / p
			}
		}
	}
	if b, err := os.ReadFile(memoryMaxFile); err == nil {
		if n, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil {
			m.MemoryBytes = n
		}
	}
	if m.MemoryBytes < 0 {
		m.MemoryBytes = memTotal()
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dataPath, &st); err == nil {
		m.DiskFree = float64(st.Bavail) * float64(st.Bsize)
	}
	m.IOPS, m.IOPSAt = probeIOPS(dataPath)
	return m
}

func memTotal() float64 {
	f, err := os.Open(meminfoFile)
	if err != nil {
		return notMeasured
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fs := strings.Fields(sc.Text()); len(fs) >= 2 && fs[0] == "MemTotal:" {
			if n, err := strconv.ParseFloat(fs[1], 64); err == nil {
				return n * kib
			}
		}
	}
	return notMeasured
}
