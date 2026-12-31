package apibreaker

import (
	"sync"
	"time"
)

type Registry struct {
	settings Settings
	now      func() time.Time

	mu       sync.Mutex
	breakers map[string]*Breaker
}

func NewRegistry(settings Settings, now func() time.Time) *Registry {
	return &Registry{settings: settings, now: now, breakers: map[string]*Breaker{}}
}

func (r *Registry) Breaker(name string) *Breaker {
	r.mu.Lock()
	defer r.mu.Unlock()
	breaker, ok := r.breakers[name]
	if !ok {
		breaker = NewBreaker(name, r.settings, r.now)
		r.breakers[name] = breaker
	}
	return breaker
}
