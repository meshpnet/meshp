package session

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/sessionclient"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

const announced = "https://control.example.com"

// What the control plane's own builder sends an agent at fromVersion — the one NewServer
// built from its configuration, not a fresh one, because whether configuration reaches the
// builder is part of what is being tested.
func (f *fixture) servedFor(membershipID uuid.UUID, fromVersion uint64) *meshpv1.StateDelta {
	f.t.Helper()
	got, err := f.srv.builder.For(f.ctx, membershipID, fromVersion)
	if err != nil {
		f.t.Fatalf("For(%s, %d): %v", membershipID, fromVersion, err)
	}
	return got
}

// An announcement is not versioned, so it has to ride on whatever state an agent is sent next
// (ADR-0034). Each of the builder's ways out is a different kind of state, and an agent can be
// on any of them when it next connects — the empty delta most of all, since that is what every
// current device in a quiet network receives.
func TestAnAnnouncedAddressGoesOutWithEveryKindOfState(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.AnnounceControlURL = announced })
	alice := f.enrolDevice("alice")
	f.enrolDevice("bob")

	cases := map[string]*meshpv1.StateDelta{}
	cases["a snapshot, to an agent with nothing"] = f.servedFor(alice.membershipID, 0)

	current := f.headVersion()
	cases["an empty delta, to an agent already current"] = f.servedFor(alice.membershipID, current)

	// A version that moved on account of alice herself, which no peer list shows.
	if _, err := storeBumpVersion(f.ctx, f.store.Queries(), f.netID, alice.membershipID); err != nil {
		t.Fatal(err)
	}
	cases["a delta with nothing in it this agent can see"] = f.servedFor(alice.membershipID, current)

	behind := f.headVersion()
	f.enrolDevice("carol")
	cases["a delta, to an agent one change behind"] = f.servedFor(alice.membershipID, behind)

	snapshot, err := f.srv.builder.Snapshot(f.ctx, alice.membershipID)
	if err != nil {
		t.Fatal(err)
	}
	cases["an explicit snapshot"] = snapshot

	for name, state := range cases {
		if got := state.GetControlPlane().GetUrl(); got != announced {
			t.Errorf("%s: announced %q, want %q", name, got, announced)
		}
	}
	// And the cases are the ones they claim to be, or the test proves less than it says.
	if !isSnapshot(cases["a snapshot, to an agent with nothing"]) ||
		isSnapshot(cases["an empty delta, to an agent already current"]) ||
		isSnapshot(cases["a delta with nothing in it this agent can see"]) ||
		len(cases["a delta, to an agent one change behind"].GetUpsertPeers()) != 1 {
		t.Error("the states built are not the kinds this test is about")
	}
}

// Unset is the default, and announces nothing: the field is absent and every agent keeps the
// address it has.
func TestNothingIsAnnouncedByDefault(t *testing.T) {
	f := newFixture(t)
	alice := f.enrolDevice("alice")

	if got := f.servedFor(alice.membershipID, 0).GetControlPlane(); got != nil {
		t.Errorf("a control plane configured with no announcement announced %q", got.GetUrl())
	}
	if got := f.servedFor(alice.membershipID, f.headVersion()).GetControlPlane(); got != nil {
		t.Errorf("an empty delta announced %q", got.GetUrl())
	}
}

// recordedAnnouncements is an agent's half, remembering what it was told.
type recordedAnnouncements struct {
	mu   sync.Mutex
	seen []string
}

func (r *recordedAnnouncements) ControlPlaneAnnounced(url string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, url)
}

func (r *recordedAnnouncements) first() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) == 0 {
		return ""
	}
	return r.seen[0]
}

// End to end: configuration on the control plane, over a real session, out of a real agent's
// session client. Each side is tested alone elsewhere; this is the edge between them that
// ADR-0018 asks for, and the one that would be missing if the server built its states with a
// builder that never heard of the setting.
func TestAnAnnouncementReachesAnAgent(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.AnnounceControlURL = announced })
	alice := f.enrolDevice("alice")

	sink := &recordedAnnouncements{}
	client := sessionclient.New(sessionclient.Options{
		ControlURL:    f.http.URL,
		Identity:      alice.identity,
		MembershipID:  alice.membershipID,
		AgentVersion:  "test",
		Announcements: sink,
	})
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	go func() { _ = client.RunOnce(ctx, newCapturingApplier()) }()

	waitFor(t, "the announcement to reach the agent", func() bool { return sink.first() != "" })
	if got := sink.first(); got != announced {
		t.Errorf("the agent was told %q, want %q", got, announced)
	}
	if got := client.ControlURL(); got != f.http.URL {
		t.Errorf("the session client moved itself to %q on hearing it", got)
	}
}

// Verify is the handshake an agent trusts with its configuration, so it is checked against
// the real one: the challenge this server issues, the signature it checks, the membership
// record it looks the key up in, and the welcome it sends. A fake would only show that Verify
// agrees with the fake.
func TestVerifyAgainstARealControlPlane(t *testing.T) {
	f := newFixture(t)
	alice := f.enrolDevice("alice")
	opts := sessionclient.Options{
		ControlURL: f.http.URL, Identity: alice.identity, MembershipID: alice.membershipID, AgentVersion: "test",
	}

	if err := sessionclient.Verify(f.ctx, opts, f.netID); err != nil {
		t.Fatalf("an enrolled device could not verify the control plane it is enrolled with: %v", err)
	}
	waitFor(t, "the verifying session to be closed", func() bool { return f.hub.Count() == 0 })

	stranger, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	impostor := opts
	impostor.Identity = stranger
	if err := sessionclient.Verify(f.ctx, impostor, f.netID); !errors.Is(err, sessionclient.ErrRefused) {
		t.Errorf("a key this control plane does not hold for that membership verified: %v", err)
	}

	if err := sessionclient.Verify(f.ctx, opts, uuid.New()); !errors.Is(err, sessionclient.ErrRefused) {
		t.Errorf("a control plane that put this device in a different network verified: %v", err)
	}
}
