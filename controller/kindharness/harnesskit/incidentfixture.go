package harnesskit

import "fmt"

// IncidentWriterFixtureState is one controlled barrier-fixture state.
type IncidentWriterFixtureState string

const (
	IncidentWriterInvalidationPending IncidentWriterFixtureState = "InvalidationPending"
	IncidentWriterInvalidated         IncidentWriterFixtureState = "Invalidated"
)

// IncidentWriterFixture is an immutable controlled fixture input. Its checkpoint has no mutator.
type IncidentWriterFixture struct {
	state           IncidentWriterFixtureState
	sourcePosition  uint64
	retryCheckpoint uint64
}

// NewIncidentWriterFixture validates one synthetic barrier-fixture state.
func NewIncidentWriterFixture(state IncidentWriterFixtureState, sourcePosition, retryCheckpoint uint64) (IncidentWriterFixture, error) {
	fixture := IncidentWriterFixture{state: state, sourcePosition: sourcePosition, retryCheckpoint: retryCheckpoint}
	if err := fixture.validate(); err != nil {
		return IncidentWriterFixture{}, err
	}
	return fixture, nil
}

func (f IncidentWriterFixture) validate() error {
	switch f.state {
	case IncidentWriterInvalidationPending, IncidentWriterInvalidated:
	default:
		return fmt.Errorf("unknown incident-writer fixture state %q", f.state)
	}
	if f.retryCheckpoint > f.sourcePosition {
		return fmt.Errorf("retry checkpoint %d is after source position %d", f.retryCheckpoint, f.sourcePosition)
	}
	return nil
}

// State returns the controlled fixture state.
func (f IncidentWriterFixture) State() IncidentWriterFixtureState { return f.state }

// SourcePosition returns the last admitted source position.
func (f IncidentWriterFixture) SourcePosition() uint64 { return f.sourcePosition }

// RetryCheckpoint returns the immutable retry checkpoint.
func (f IncidentWriterFixture) RetryCheckpoint() uint64 { return f.retryCheckpoint }

// AdvanceSourcePosition admits only a strictly later source position and preserves the checkpoint.
func (f IncidentWriterFixture) AdvanceSourcePosition(next uint64) (IncidentWriterFixture, error) {
	if err := f.validate(); err != nil {
		return IncidentWriterFixture{}, err
	}
	if next <= f.sourcePosition {
		return IncidentWriterFixture{}, fmt.Errorf("source position %d does not advance beyond %d", next, f.sourcePosition)
	}
	f.sourcePosition = next
	return f, nil
}

// Invalidate performs the single pending-to-invalidated transition and preserves both positions.
func (f IncidentWriterFixture) Invalidate() (IncidentWriterFixture, error) {
	if err := f.validate(); err != nil {
		return IncidentWriterFixture{}, err
	}
	if f.state != IncidentWriterInvalidationPending {
		return IncidentWriterFixture{}, fmt.Errorf("incident-writer fixture state %q cannot be invalidated", f.state)
	}
	f.state = IncidentWriterInvalidated
	return f, nil
}
