// Package benchutil reports latency percentiles from Go benchmarks.
package benchutil

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// Samples collects per-iteration durations, up to a fixed cap.
type Samples struct{ d []time.Duration }

// NewSamples returns a collector that keeps at most n samples.
func NewSamples(n int) *Samples { return &Samples{d: make([]time.Duration, 0, n)} }

// Add records one duration if there is room.
func (s *Samples) Add(d time.Duration) {
	if len(s.d) < cap(s.d) {
		s.d = append(s.d, d)
	}
}

// ClockResolution estimates the smallest step time.Since can observe. On
// Windows, Go's monotonic clock moves in steps of about 0.5 ms, which makes
// per-call percentiles of microsecond operations meaningless.
var ClockResolution = sync.OnceValue(func() time.Duration {
	min := time.Hour
	for range 200_000 {
		if d := time.Since(time.Now()); d > 0 && d < min {
			min = d
		}
	}
	return min
})

// Report adds p50, p95 and p99 (in nanoseconds) to the benchmark output, or
// logs why it cannot.
func (s *Samples) Report(b *testing.B) {
	if len(s.d) == 0 {
		return
	}
	if res := ClockResolution(); res > time.Microsecond {
		b.Logf("clock resolution %v is too coarse for per-call percentiles; reporting the mean only", res)
		return
	}
	sorted := slices.Clone(s.d)
	slices.Sort(sorted)
	at := func(p float64) float64 { return float64(sorted[int(p*float64(len(sorted)-1))].Nanoseconds()) }
	b.ReportMetric(at(0.50), "p50-ns")
	b.ReportMetric(at(0.95), "p95-ns")
	b.ReportMetric(at(0.99), "p99-ns")
}
