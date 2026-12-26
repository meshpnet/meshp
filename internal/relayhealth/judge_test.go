package relayhealth

import (
	"fmt"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/store"
)

func intPtr(n int) *int { return &n }

func describe(p *bool) string {
	if p == nil {
		return "unknown"
	}
	return fmt.Sprint(*p)
}

// Every rule the relays listing reports, as a table. The two rows the whole feature exists to
// get right are the draining ones: a draining relay with sessions on it is never drained, and
// a draining relay whose only answer of zero is old is not known to be drained either.
func TestJudge(t *testing.T) {
	now := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }

	cases := []struct {
		name     string
		state    string
		seen     *time.Time
		sessions *int

		health   Health
		count    *int
		drained  *bool
		silenced time.Duration
	}{
		{
			name: "never answered and still handed out", state: store.RelayActive,
			health: Unknown, drained: boolPtr(false),
		},
		{
			// What an old relay looks like after the control plane is upgraded, and what
			// a new relay nobody can reach looks like. Not down, and not drained.
			name: "never answered while draining", state: store.RelayDraining,
			health: Unknown,
		},
		{
			name: "answering and handed out", state: store.RelayActive, seen: ago(5 * time.Second), sessions: intPtr(3),
			health: Up, count: intPtr(3), drained: boolPtr(false),
		},
		{
			// A relay still being handed out is never drained, even empty: a session can
			// arrive the moment after the answer.
			name: "answering empty and still handed out", state: store.RelayActive, seen: ago(5 * time.Second), sessions: intPtr(0),
			health: Up, count: intPtr(0), drained: boolPtr(false),
		},
		{
			name: "draining with sessions still on it", state: store.RelayDraining, seen: ago(5 * time.Second), sessions: intPtr(2),
			health: Up, count: intPtr(2), drained: boolPtr(false),
		},
		{
			name: "draining and empty", state: store.RelayDraining, seen: ago(5 * time.Second), sessions: intPtr(0),
			health: Up, count: intPtr(0), drained: boolPtr(true),
		},
		{
			name: "disabled and empty", state: store.RelayDisabled, seen: ago(5 * time.Second), sessions: intPtr(0),
			health: Up, count: intPtr(0), drained: boolPtr(true),
		},
		{
			name: "disabled with a session left", state: store.RelayDisabled, seen: ago(5 * time.Second), sessions: intPtr(1),
			health: Up, count: intPtr(1), drained: boolPtr(false),
		},
		{
			// Silence exactly at the threshold is still up; one second past it is not.
			name: "at the edge of silence", state: store.RelayActive, seen: ago(SilentAfter), sessions: intPtr(1),
			health: Up, count: intPtr(1), drained: boolPtr(false),
		},
		{
			name: "silent while handed out", state: store.RelayActive, seen: ago(SilentAfter + time.Second), sessions: intPtr(1),
			health: Silent, drained: boolPtr(false), silenced: SilentAfter + time.Second,
		},
		{
			// The last thing it said was zero, and that was a while ago. Somebody may have
			// arrived since — an agent holding old desired state can still say hello — so
			// nobody can say it is empty.
			name: "silent while draining, after an answer of zero", state: store.RelayDraining, seen: ago(10 * time.Minute), sessions: intPtr(0),
			health: Silent, silenced: 10 * time.Minute,
		},
		{
			// A replica slightly ahead of this one is not a fault.
			name: "slightly in the future", state: store.RelayDraining, seen: ago(-5 * time.Second), sessions: intPtr(0),
			health: Up, count: intPtr(0), drained: boolPtr(true),
		},
		{
			// A replica far ahead would keep a dead relay up for as long as its clock is
			// wrong. That is the one mistake this must not make.
			name: "far in the future", state: store.RelayDraining, seen: ago(-time.Hour), sessions: intPtr(0),
			health: Unknown,
		},
		{
			// Answered, with no count recorded. Not a state the store produces, and if it
			// ever did, an unknown count must not read as an empty relay.
			name: "answered without a count", state: store.RelayDraining, seen: ago(time.Second),
			health: Up,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Judge(store.Relay{Slug: "relay1", State: c.state, LastSeenAt: c.seen, Sessions: c.sessions}, now)

			if got.Health != c.health {
				t.Errorf("health %s, want %s", got.Health, c.health)
			}
			switch {
			case c.count == nil && got.Sessions != nil:
				t.Errorf("reports %d sessions, want no current count", *got.Sessions)
			case c.count != nil && got.Sessions == nil:
				t.Errorf("reports no count, want %d", *c.count)
			case c.count != nil && *got.Sessions != *c.count:
				t.Errorf("reports %d sessions, want %d", *got.Sessions, *c.count)
			}
			if describe(got.Drained) != describe(c.drained) {
				t.Errorf("drained is %s, want %s", describe(got.Drained), describe(c.drained))
			}
			if got.SilentFor != c.silenced {
				t.Errorf("silent for %s, want %s", got.SilentFor, c.silenced)
			}
		})
	}
}

// The two properties as properties, over every state and a spread of ages and counts, so a
// rule added later cannot satisfy the table above and break them somewhere it does not look.
func TestNoRelayIsCalledDrainedWhileItHoldsSessionsOrUpWhileSilent(t *testing.T) {
	now := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	states := []string{store.RelayActive, store.RelayDraining, store.RelayDisabled}
	ages := []time.Duration{-2 * time.Hour, -SilentAfter - time.Second, 0, time.Second,
		SilentAfter, SilentAfter + time.Nanosecond, time.Hour}

	for _, state := range states {
		for _, age := range ages {
			for _, n := range []int{0, 1, 50} {
				seen := now.Add(-age)
				got := Judge(store.Relay{State: state, LastSeenAt: &seen, Sessions: intPtr(n)}, now)

				if got.Drained != nil && *got.Drained && n > 0 {
					t.Errorf("%s, last answered %s ago with %d sessions: called drained", state, age, n)
				}
				if got.Health == Up && (age > SilentAfter || age < -SilentAfter) {
					t.Errorf("%s, last answered %s ago: called up", state, age)
				}
				if got.Drained != nil && *got.Drained && got.Health != Up {
					t.Errorf("%s, last answered %s ago: called drained while %s", state, age, got.Health)
				}
				if got.Drained != nil && *got.Drained && state == store.RelayActive {
					t.Errorf("a relay still handed out was called drained")
				}
			}
		}
	}
}
