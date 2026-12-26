package relayhealth

import (
	"time"

	"github.com/meshpnet/meshp/internal/store"
)

// Health is whether a relay is up, as far as this control plane can know.
type Health string

const (
	// Up means some replica heard from the relay within SilentAfter.
	Up Health = "up"

	// Silent means the relay has answered before and has not for longer than SilentAfter.
	//
	// Not "down", because that is more than this control plane knows: it cannot tell a
	// relay that has stopped from one it can no longer reach, or from one that has been
	// replaced by a version too old to answer. It can say how long the silence has lasted,
	// and does.
	Silent Health = "silent"

	// Unknown means there is nothing current to judge by: the relay has never answered,
	// which is what a relay older than the question looks like, and what one no replica has
	// ever reached looks like too. Deliberately not a verdict — an upgrade that reached the
	// control plane before the relay must not read as an outage.
	Unknown Health = "unknown"
)

// Judgement is what a relay's record means at a given instant.
type Judgement struct {
	Health Health

	// Sessions is how many sessions the relay holds, present only while it is Up. The last
	// count from a relay that has gone silent is not a current count, and repeating it
	// would be a number that stops changing exactly when it matters.
	Sessions *int

	// Drained answers the question a drain is waiting on: can this relay be turned off
	// without taking a session with it.
	//
	// True only for a relay that agents are not being told about (draining or disabled),
	// that is Up, and whose current answer is zero sessions. False for a relay still being
	// handed out, whatever it holds — a new session can arrive at any moment — and for one
	// whose current answer is not zero. Nil when it cannot be known, which is any relay not
	// handed out that is not Up: an old answer of zero says nothing about who has arrived
	// since, and nil is the honest answer to "has it emptied" when nobody can see.
	Drained *bool

	// SilentFor is how long since the relay last answered, set only when Silent. The fault
	// a consumer shows says it, and computing it here keeps the clock the server's.
	SilentFor time.Duration
}

// Judge decides what a relay's record means at now.
//
// now is the reader's clock and LastSeenAt is a writer's, which on several replicas are two
// clocks. A record slightly in the future is a replica slightly ahead and is read as current.
// One further ahead than SilentAfter cannot be judged at all: read as current it would keep
// a dead relay up for as long as that clock is wrong, which is the one mistake this must not
// make, so it is Unknown until a replica whose clock is right next hears from the relay and
// replaces the record.
func Judge(relay store.Relay, now time.Time) Judgement {
	var j Judgement
	handedOut := relay.State == store.RelayActive

	j.Health = Unknown
	if relay.LastSeenAt != nil {
		switch age := now.Sub(*relay.LastSeenAt); {
		case age > SilentAfter:
			j.Health = Silent
			j.SilentFor = age
		case age >= -SilentAfter:
			j.Health = Up
		}
	}

	if j.Health == Up && relay.Sessions != nil {
		n := *relay.Sessions
		j.Sessions = &n
	}

	switch {
	case handedOut:
		j.Drained = boolPtr(false)
	case j.Sessions != nil:
		j.Drained = boolPtr(*j.Sessions == 0)
	}
	return j
}

func boolPtr(b bool) *bool { return &b }
