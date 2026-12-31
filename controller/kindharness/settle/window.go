package settle

import "time"

// Sampling window of one trial, all relative to t0.
const (
	SettleFloor = 90 * time.Second
	QuietPeriod = 30 * time.Second
	SampleCap   = 150 * time.Second
)

// Sampler tracks the newest first-seen probe audit event after t0.
type Sampler struct {
	T0   int64
	last int64
}

// Observe records one probe-attributed first-seen time.
func (s *Sampler) Observe(firstSeen int64) {
	if firstSeen > s.T0 && firstSeen > s.last {
		s.last = firstSeen
	}
}

// Done reports the sampling endpoint: the floor, then a quiet period, capped.
func (s *Sampler) Done(now int64) bool {
	since := time.Duration(now - s.T0)
	if since >= SampleCap {
		return true
	}
	return since >= SettleFloor && (s.last == 0 || time.Duration(now-s.last) >= QuietPeriod)
}

// Close returns right-censoring and the trial's pin input.
func (s *Sampler) Close(watchesEnded bool) (censored bool, input time.Duration) {
	var largest time.Duration
	if s.last != 0 {
		largest = time.Duration(s.last - s.T0)
	}
	if !watchesEnded || largest > SampleCap-QuietPeriod {
		return true, SampleCap
	}
	return false, largest
}
