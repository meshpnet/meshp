package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func relayBySlug(t *testing.T, s *Store, slug string) Relay {
	t.Helper()
	relays, err := s.ListRelays(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range relays {
		if r.Slug == slug {
			return r
		}
	}
	t.Fatalf("no relay %q", slug)
	return Relay{}
}

// A relay nobody has heard from has no time and no count, and specifically not a count of
// zero: zero is "empty", the answer a drain is waiting for, and the default must not give it.
func TestARelayNeverHeardFromHasNoCount(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	if err := s.SyncRelaysFromConfig(ctx, map[string][]string{"relay1": {"relay1.example:3478"}}); err != nil {
		t.Fatal(err)
	}

	r := relayBySlug(t, s, "relay1")
	if r.LastSeenAt != nil || r.Sessions != nil {
		t.Errorf("a relay nobody has heard from has last_seen_at=%v sessions=%v, want both unknown",
			r.LastSeenAt, r.Sessions)
	}
}

// Every replica asks every relay, so answers arrive out of order. An older answer landing
// after a newer one must not put its count back: for a drain, that is the difference between
// "empty" and "somebody reconnected".
func TestAnOlderAnswerDoesNotReplaceANewerOne(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	if err := s.SyncRelaysFromConfig(ctx, map[string][]string{"relay1": {"relay1.example:3478"}}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)

	// Replica B heard one session at t0+5s and wrote first.
	if won, err := s.RecordRelaySeen(ctx, "relay1", t0.Add(5*time.Second), 1); err != nil || !won {
		t.Fatalf("recording the first answer: won=%v err=%v", won, err)
	}
	// Replica A heard zero at t0, and its write arrives late.
	won, err := s.RecordRelaySeen(ctx, "relay1", t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Error("an older answer was reported as recorded over a newer one")
	}

	r := relayBySlug(t, s, "relay1")
	if r.Sessions == nil || *r.Sessions != 1 {
		t.Fatalf("after a late, older answer of zero the relay holds %v sessions, want the newer 1", r.Sessions)
	}
	if !r.LastSeenAt.Equal(t0.Add(5 * time.Second)) {
		t.Errorf("last_seen_at is %v, want the newer answer's %v", r.LastSeenAt, t0.Add(5*time.Second))
	}

	// And a newer one does replace it.
	if won, err := s.RecordRelaySeen(ctx, "relay1", t0.Add(20*time.Second), 0); err != nil || !won {
		t.Fatalf("a newer answer: won=%v err=%v", won, err)
	}
	if r := relayBySlug(t, s, "relay1"); r.Sessions == nil || *r.Sessions != 0 {
		t.Errorf("after a newer answer of zero the relay holds %v sessions", r.Sessions)
	}
}

// Moving only forward is about answers seconds apart. A replica whose clock was a year ahead
// for one round would otherwise leave a record no correct replica could replace, and the relay
// unknown — so never seen to have drained — for the whole of that year.
func TestARecordFromTheFutureDoesNotHoldARelayHostage(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	if err := s.SyncRelaysFromConfig(ctx, map[string][]string{"relay1": {"relay1.example:3478"}}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	if won, err := s.RecordRelaySeen(ctx, "relay1", t0.AddDate(1, 0, 0), 7); err != nil || !won {
		t.Fatalf("recording the wrong clock's answer: won=%v err=%v", won, err)
	}
	if won, err := s.RecordRelaySeen(ctx, "relay1", t0, 0); err != nil || !won {
		t.Fatalf("a correct replica could not replace a record a year ahead: won=%v err=%v", won, err)
	}
	r := relayBySlug(t, s, "relay1")
	if r.Sessions == nil || *r.Sessions != 0 || !r.LastSeenAt.Equal(t0) {
		t.Errorf("the relay reads %v sessions at %v, want 0 at %v", r.Sessions, r.LastSeenAt, t0)
	}
}

// A restart refreshes a relay's endpoints from configuration, and must not forget what it last
// said: the record belongs to the relay, and every replica restarting in turn during a deploy
// would otherwise make every relay unknown for a round.
func TestARestartKeepsWhatARelayLastSaid(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	config := map[string][]string{"relay1": {"relay1.example:3478"}}
	if err := s.SyncRelaysFromConfig(ctx, config); err != nil {
		t.Fatal(err)
	}
	seen := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	if _, err := s.RecordRelaySeen(ctx, "relay1", seen, 4); err != nil {
		t.Fatal(err)
	}

	config["relay1"] = []string{"relay1.example:443", "relay1.example:3478"}
	if err := s.SyncRelaysFromConfig(ctx, config); err != nil {
		t.Fatal(err)
	}

	r := relayBySlug(t, s, "relay1")
	if r.LastSeenAt == nil || !r.LastSeenAt.Equal(seen) || r.Sessions == nil || *r.Sessions != 4 {
		t.Errorf("after a restart the relay was last seen %v holding %v, want %v holding 4",
			r.LastSeenAt, r.Sessions, seen)
	}
	if len(r.Endpoints) != 2 {
		t.Errorf("the endpoints were not refreshed: %v", r.Endpoints)
	}
}

// An answer for a relay configuration no longer names records nothing, and is not an error:
// a replica can be mid-round when another restarts with a shorter MESHP_RELAYS.
func TestAnAnswerFromARelayNoLongerConfiguredIsDropped(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	won, err := s.RecordRelaySeen(ctx, "gone", time.Now(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Error("an answer for a relay that does not exist was recorded")
	}
	if _, err := s.RecordRelaySeen(ctx, "gone", time.Now(), -1); err == nil {
		t.Error("a negative session count was accepted")
	}
}

// Draining takes a relay out of what agents are told and leaves it in what an operator sees,
// and a restart does not undo it: configuration names relays, and only a person changes the
// state of one.
func TestADrainedRelayStaysDrainedAcrossARestart(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	configured := map[string][]string{"relay1": {"relay1.example:3478"}, "relay2": {"relay2.example:3478"}}
	if err := s.SyncRelaysFromConfig(ctx, configured); err != nil {
		t.Fatal(err)
	}
	offered := func() string {
		t.Helper()
		relays, err := s.ActiveRelays(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, r := range relays {
			names = append(names, r.Slug)
		}
		return strings.Join(names, " ")
	}

	got, err := s.SetRelayState(ctx, SetRelayStateRequest{Slug: "relay1", State: RelayDraining, Actor: BootstrapActor()})
	if err != nil || got.State != RelayDraining {
		t.Fatalf("draining: %+v, %v", got, err)
	}
	if offered() != "relay2" {
		t.Errorf("agents are told about %q, want only relay2", offered())
	}
	if err := s.SyncRelaysFromConfig(ctx, configured); err != nil {
		t.Fatal(err)
	}
	if offered() != "relay2" || relayBySlug(t, s, "relay1").State != RelayDraining {
		t.Errorf("a restart put a drained relay back: agents are told about %q", offered())
	}
	var audited int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'relay.state_changed'`).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Errorf("%d audit events for one decision", audited)
	}

	if _, err := s.SetRelayState(ctx, SetRelayStateRequest{Slug: "relay1", State: "resting", Actor: BootstrapActor()}); !errors.Is(err, ErrBadRelayState) {
		t.Errorf("a state that does not exist: %v", err)
	}
	if _, err := s.SetRelayState(ctx, SetRelayStateRequest{Slug: "relay9", State: RelayActive, Actor: BootstrapActor()}); !errors.Is(err, ErrNoSuchRelay) {
		t.Errorf("a relay that does not exist: %v", err)
	}
}
