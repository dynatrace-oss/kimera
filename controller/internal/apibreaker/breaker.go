package apibreaker

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var ErrOpen = errors.New("dependency circuit breaker open")

type State string

const (
	StateClosed   State = "closed"
	StateOpen     State = "open"
	StateHalfOpen State = "half-open"
)

type Outcome int

const (
	OutcomeSuccess Outcome = iota
	OutcomeTrip
	OutcomeNeutral
)

type Settings struct {
	FailureThreshold int
	OpenDuration     time.Duration
	HalfOpenProbes   int
}

type Permit struct {
	probe      bool
	generation uint64
}

type TransitionObserver func(name string, state State)

type Breaker struct {
	name     string
	settings Settings
	now      func() time.Time

	mu             sync.Mutex
	state          State
	consecutive    int
	openedAt       time.Time
	probesInFlight int
	generation     uint64
	observer       TransitionObserver
}

func NewBreaker(name string, settings Settings, now func() time.Time) *Breaker {
	if settings.FailureThreshold < 1 {
		settings.FailureThreshold = 1
	}
	if settings.OpenDuration <= 0 {
		settings.OpenDuration = 30 * time.Second
	}
	if settings.HalfOpenProbes < 1 {
		settings.HalfOpenProbes = 1
	}
	if now == nil {
		now = time.Now
	}
	return &Breaker{name: name, settings: settings, now: now, state: StateClosed}
}

func (b *Breaker) SetObserver(observer TransitionObserver) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.observer = observer
}

func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

func (b *Breaker) Admit() (Permit, error) {
	b.mu.Lock()
	var observer TransitionObserver
	if b.state == StateOpen {
		if b.now().Before(b.openedAt.Add(b.settings.OpenDuration)) {
			b.mu.Unlock()
			return Permit{}, fmt.Errorf("%s: %w", b.name, ErrOpen)
		}
		observer = b.transitionLocked(StateHalfOpen)
	}
	if b.state == StateHalfOpen {
		if b.probesInFlight >= b.settings.HalfOpenProbes {
			b.mu.Unlock()
			return Permit{}, fmt.Errorf("%s: %w", b.name, ErrOpen)
		}
		b.probesInFlight++
		permit := Permit{probe: true, generation: b.generation}
		b.mu.Unlock()
		notify(observer, b.name, StateHalfOpen)
		return permit, nil
	}
	permit := Permit{generation: b.generation}
	b.mu.Unlock()
	return permit, nil
}

func (b *Breaker) Complete(permit Permit, outcome Outcome) {
	b.mu.Lock()
	if permit.generation != b.generation {
		b.mu.Unlock()
		return
	}
	if permit.probe && b.probesInFlight > 0 {
		b.probesInFlight--
	}
	var observer TransitionObserver
	state := b.state
	switch b.state {
	case StateClosed:
		switch outcome {
		case OutcomeSuccess:
			b.consecutive = 0
		case OutcomeTrip:
			b.consecutive++
			if b.consecutive >= b.settings.FailureThreshold {
				observer = b.transitionLocked(StateOpen)
				state = StateOpen
			}
		}
	case StateHalfOpen:
		if !permit.probe {
			b.mu.Unlock()
			return
		}
		switch outcome {
		case OutcomeSuccess:
			observer = b.transitionLocked(StateClosed)
			state = StateClosed
		case OutcomeTrip:
			observer = b.transitionLocked(StateOpen)
			state = StateOpen
		}
	}
	b.mu.Unlock()
	notify(observer, b.name, state)
}

func (b *Breaker) transitionLocked(state State) TransitionObserver {
	b.state = state
	b.generation++
	if state == StateOpen {
		b.openedAt = b.now()
	}
	if state == StateClosed {
		b.consecutive = 0
		b.probesInFlight = 0
	}
	return b.observer
}

func notify(observer TransitionObserver, name string, state State) {
	if observer != nil {
		observer(name, state)
	}
}
