// Package hoststats samples host-wide CPU time. Linux /proc/stat aggregates
// all CPUs, so the result is 0..100% for the whole machine, not per-core load.
package hoststats

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
)

type Sampler struct {
	mu          sync.Mutex
	total, idle uint64
	ready       bool
}

// CPUPercent returns nil on the first sample, counter reset or unavailable data.
// It never substitutes zero for an unavailable measurement.
func (s *Sampler) CPUPercent() *float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		s.mu.Lock()
		s.ready = false
		s.mu.Unlock()
		return nil
	}
	return s.sample(string(b))
}

func (s *Sampler) sample(raw string) *float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	total, idle, err := parseCPU(raw)
	if err != nil {
		s.ready = false
		return nil
	}
	previousTotal, previousIdle, ready := s.total, s.idle, s.ready
	s.total, s.idle, s.ready = total, idle, true
	if !ready || total <= previousTotal || idle < previousIdle {
		return nil
	}
	deltaTotal, deltaIdle := total-previousTotal, idle-previousIdle
	if deltaIdle > deltaTotal {
		return nil
	}
	percent := float64(deltaTotal-deltaIdle) / float64(deltaTotal) * 100
	return &percent
}

func parseCPU(raw string) (uint64, uint64, error) {
	line, _, _ := strings.Cut(raw, "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, fmt.Errorf("invalid aggregate CPU counters")
	}
	var total, idle uint64
	// guest and guest_nice are already included in user and nice; do not add
	// them twice. Treat iowait as idle, consistent with common CPU monitors.
	for i := 1; i < len(fields) && i <= 8; i++ {
		value, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return 0, 0, err
		}
		total += value
		if i == 4 || i == 5 {
			idle += value
		}
	}
	return total, idle, nil
}
