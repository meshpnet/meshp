package sessionclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/meshpnet/meshp/internal/keys"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// verifyingControl is a control plane that checks what fakeControl does not: that the hello is
// signed by the device it knows, over a challenge it issued, for the membership it knows.
//
// Moving a device is only safe if "verified" means the real handshake, so the thing it is
// verified against has to be able to say no. A fake that accepted anything would let a Verify
// that skipped the signature pass every test here.
type verifyingControl struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	identity   []byte
	membership uuid.UUID
	network    uuid.UUID
	issued     map[string]bool
	accepted   []*meshpv1.ClientHello
	refused    int
	open       int

	// answerNetwork, when set, is the network the welcome names instead of the real one.
	answerNetwork string
	// before is sent ahead of the welcome, which control planes older than ADR-0037 could do
	// with the first state: they queued both at once and wrote whichever the loop picked first.
	before []*meshpv1.ServerMessage
	// then is sent after the welcome, in order.
	then []*meshpv1.ServerMessage
}

func newVerifyingControl(t *testing.T, identity keys.Identity, membership, network uuid.UUID) *verifyingControl {
	t.Helper()
	vc := &verifyingControl{
		t: t, identity: identity.Public, membership: membership, network: network,
		issued: map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/session/challenge", func(w http.ResponseWriter, _ *http.Request) {
		challenge := make([]byte, 32)
		_, _ = rand.Read(challenge)
		vc.mu.Lock()
		vc.issued[string(challenge)] = true
		vc.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"challenge": base64.StdEncoding.EncodeToString(challenge),
		})
	})
	mux.HandleFunc("GET /api/v1/session", vc.serve)
	vc.srv = httptest.NewServer(mux)
	t.Cleanup(vc.srv.Close)
	return vc
}

func (vc *verifyingControl) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	ctx := context.Background()

	_, data, err := conn.Read(ctx)
	if err != nil {
		return
	}
	var msg meshpv1.ClientMessage
	if proto.Unmarshal(data, &msg) != nil || msg.GetHello() == nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}
	hello := msg.GetHello()

	vc.mu.Lock()
	known := vc.issued[string(hello.GetChallenge())] &&
		string(hello.GetIdentityPublicKey()) == string(vc.identity) &&
		hello.GetMembershipId() == vc.membership.String()
	delete(vc.issued, string(hello.GetChallenge()))
	if known && keys.VerifyIdentity(hello.GetIdentityPublicKey(), hello.GetChallenge(), hello.GetChallengeSignature()) != nil {
		known = false
	}
	if !known {
		vc.refused++
		vc.mu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}
	vc.accepted = append(vc.accepted, hello)
	vc.open++
	network := vc.network.String()
	if vc.answerNetwork != "" {
		network = vc.answerNetwork
	}
	out := append([]*meshpv1.ServerMessage(nil), vc.before...)
	out = append(out, &meshpv1.ServerMessage{Payload: &meshpv1.ServerMessage_Hello{Hello: &meshpv1.ServerHello{
		SessionId: uuid.NewString(), MembershipId: vc.membership.String(), NetworkId: network,
	}}})
	out = append(out, vc.then...)
	vc.mu.Unlock()
	defer func() {
		vc.mu.Lock()
		vc.open--
		vc.mu.Unlock()
	}()

	for _, out := range out {
		encoded, _ := proto.Marshal(out)
		if err := conn.Write(ctx, websocket.MessageBinary, encoded); err != nil {
			return
		}
	}
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
	}
}

func (vc *verifyingControl) URL() string { return vc.srv.URL }

func (vc *verifyingControl) acceptedHellos() []*meshpv1.ClientHello {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	return append([]*meshpv1.ClientHello(nil), vc.accepted...)
}

func (vc *verifyingControl) refusals() int {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	return vc.refused
}

func (vc *verifyingControl) openSessions() int {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	return vc.open
}

func (vc *verifyingControl) set(f func(*verifyingControl)) {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	f(vc)
}

func newDevice(t *testing.T) (keys.Identity, uuid.UUID, uuid.UUID) {
	t.Helper()
	identity, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return identity, uuid.New(), uuid.New()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// --- Verify ------------------------------------------------------------------

// The case that matters: an address whose control plane knows this device is accepted, and
// the session it took to find out is closed again rather than left holding a slot.
func TestVerifyAcceptsAControlPlaneThatKnowsThisDevice(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)

	err := Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: identity, MembershipID: membership}, network)
	if err != nil {
		t.Fatalf("a control plane that knows this device was refused: %v", err)
	}
	if len(vc.acceptedHellos()) != 1 {
		t.Fatalf("the control plane accepted %d sessions; verifying should be exactly one", len(vc.acceptedHellos()))
	}
	eventually(t, "the verifying session to be closed", func() bool { return vc.openSessions() == 0 })
}

// An address that answers, issues a challenge and then refuses the signature is the shape of
// a different deployment, or of a typo that happens to resolve. It must not pass.
func TestVerifyRefusesAControlPlaneThatDoesNotKnowThisDevice(t *testing.T) {
	identity, membership, network := newDevice(t)
	stranger, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	vc := newVerifyingControl(t, stranger, membership, network) // knows somebody else

	err = Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: identity, MembershipID: membership}, network)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Verify = %v, want ErrRefused", err)
	}
	if vc.refusals() != 1 {
		t.Errorf("the control plane saw %d refused hellos, want 1: Verify did not present a signature", vc.refusals())
	}
}

// The signature is the device's proof, so it is what has to be checked — not merely that a
// hello arrived. A hello signed by the wrong key must fail even when everything else in it is
// right.
func TestVerifySignsWithTheIdentityItWasGiven(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)

	impostor, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// The impostor claims the right public key and signs with its own private one.
	forged := keys.Identity{Public: identity.Public, Private: impostor.Private}

	err = Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: forged, MembershipID: membership}, network)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("a hello signed with the wrong key was accepted: %v", err)
	}
}

// A control plane that welcomes the device into a different network is not the deployment it
// belongs to. Moving there would strand it somewhere that does not know it.
func TestVerifyRefusesAWelcomeIntoAnotherNetwork(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)
	vc.set(func(vc *verifyingControl) { vc.answerNetwork = uuid.NewString() })

	err := Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: identity, MembershipID: membership}, network)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network") {
		t.Fatalf("Verify = %v, want a refusal naming the network", err)
	}
}

// A control plane older than ADR-0037 could write the first state ahead of the welcome, and an
// agent may be newer than the one it is asked to move to. Found by running Verify against a
// real one: insisting on the welcome first refused a control plane that knew this device about
// half the time.
func TestVerifyPassesOverStateThatArrivesBeforeTheWelcome(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)
	vc.set(func(vc *verifyingControl) { vc.before = []*meshpv1.ServerMessage{snapshotAt(3, "")} })

	err := Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: identity, MembershipID: membership}, network)
	if err != nil {
		t.Fatalf("a control plane that sent its first state ahead of the welcome was refused: %v", err)
	}
}

// But something that answers the WebSocket and never welcomes this device has not accepted it,
// however much else it says.
func TestVerifyRequiresAWelcome(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)
	vc.set(func(vc *verifyingControl) {
		for range 2 * maxBeforeWelcome {
			vc.before = append(vc.before, &meshpv1.ServerMessage{Payload: &meshpv1.ServerMessage_HeartbeatAck{
				HeartbeatAck: &meshpv1.HeartbeatAck{},
			}})
		}
	})

	err := Verify(t.Context(), Options{ControlURL: vc.URL(), Identity: identity, MembershipID: membership}, network)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Verify = %v, want a refusal for a server that never welcomed this device", err)
	}
}

// Nothing listening is a failure too, and a different one: it is not a refusal.
func TestVerifyFailsWhereNothingAnswers(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)
	dead := vc.URL()
	vc.srv.Close()

	err := Verify(t.Context(), Options{ControlURL: dead, Identity: identity, MembershipID: membership}, network)
	if err == nil {
		t.Fatal("an address with nothing listening verified")
	}
	if errors.Is(err, ErrRefused) {
		t.Errorf("nothing answering was reported as a refusal, which sends somebody to the wrong place: %v", err)
	}
}

// The same rules as `meshp join`, before anything is sent anywhere.
func TestVerifyRefusesAnAddressThatIsNotAControlURL(t *testing.T) {
	identity, membership, network := newDevice(t)
	err := Verify(t.Context(), Options{
		ControlURL: "http://control.example.com", Identity: identity, MembershipID: membership,
	}, network)
	if err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("Verify = %v, want the plaintext refusal controlurl gives", err)
	}
}

// --- moving a running session -------------------------------------------------

func snapshotAt(version uint64, announce string) *meshpv1.ServerMessage {
	delta := &meshpv1.StateDelta{FromVersion: 0, ToVersion: version}
	if announce != "" {
		delta.ControlPlane = &meshpv1.ControlPlane{Url: announce}
	}
	return &meshpv1.ServerMessage{Payload: &meshpv1.ServerMessage_StateDelta{StateDelta: delta}}
}

// deltaAt is a change to a state already held, which carries the announcement as a snapshot does.
func deltaAt(from, to uint64, announce string) *meshpv1.ServerMessage {
	msg := snapshotAt(to, announce)
	msg.GetStateDelta().FromVersion = from
	return msg
}

// A move takes effect now: the session at the old address is dropped and the next one opens
// at the new address without sitting out a backoff. And the desired state already folded is
// kept, so the new control plane is asked for a delta from where this device is rather than
// for the whole network again.
func TestMoveToReconnectsAtTheNewAddressAndKeepsState(t *testing.T) {
	identity, membership, network := newDevice(t)
	from := newVerifyingControl(t, identity, membership, network)
	from.set(func(vc *verifyingControl) { vc.then = []*meshpv1.ServerMessage{snapshotAt(7, "")} })
	to := newVerifyingControl(t, identity, membership, network)

	client := New(Options{ControlURL: from.URL(), Identity: identity, MembershipID: membership})
	applier := &recordingApplier{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = client.Run(ctx, applier) }()

	eventually(t, "the first session to apply state", func() bool { return client.AppliedVersion() == 7 })

	if err := client.MoveTo(to.URL()); err != nil {
		t.Fatalf("MoveTo: %v", err)
	}
	if got := client.ControlURL(); got != to.URL() {
		t.Errorf("ControlURL = %q after the move, want %q", got, to.URL())
	}

	moved := time.Now()
	eventually(t, "a session at the new address", func() bool { return len(to.acceptedHellos()) == 1 })
	// minBackoff is half a second and jitter can stretch it; well under that is the
	// reconnect loop skipping the wait, which is the point.
	if took := time.Since(moved); took > 2*time.Second {
		t.Errorf("reconnecting at the new address took %s; a move should not wait out a backoff", took)
	}
	eventually(t, "the old session to be dropped", func() bool { return from.openSessions() == 0 })

	if got := to.acceptedHellos()[0].GetAppliedStateVersion(); got != 7 {
		t.Errorf("the new session asked from version %d, want 7: the move threw away desired state", got)
	}
}

// MoveTo refuses what join would refuse. It is the last step of a move rather than the
// decision, but a client that took any string would be one bad caller away from dialling it.
func TestMoveToRefusesAnUnusableAddressAndKeepsTheOldOne(t *testing.T) {
	identity, membership, _ := newDevice(t)
	client := New(Options{ControlURL: "http://127.0.0.1:8080", Identity: identity, MembershipID: membership})

	if err := client.MoveTo("http://control.example.com"); err == nil {
		t.Fatal("a plaintext address to a remote host was taken")
	}
	if got := client.ControlURL(); got != "http://127.0.0.1:8080" {
		t.Errorf("a refused move changed the address to %q", got)
	}
}

// recordingAnnouncements remembers every address it was told about.
type recordingAnnouncements struct {
	mu  sync.Mutex
	got []string
}

func (r *recordingAnnouncements) ControlPlaneAnnounced(url string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, url)
}

func (r *recordingAnnouncements) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.got...)
}

// The client passes an announcement on and does nothing else with it: deciding whether to
// trust it belongs to the agent (ADR-0034). An announcement of the address already in use is
// not news, including when it differs only in how it was written.
func TestAnAnnouncementIsPassedOnAndNotActedOn(t *testing.T) {
	identity, membership, network := newDevice(t)
	vc := newVerifyingControl(t, identity, membership, network)
	vc.set(func(vc *verifyingControl) {
		vc.then = []*meshpv1.ServerMessage{
			snapshotAt(1, ""),                      // nothing announced
			snapshotAt(2, vc.URL()+"/"),            // this address, written differently
			snapshotAt(3, "https://moved.example"), // somewhere else
		}
	})

	sink := &recordingAnnouncements{}
	client := New(Options{
		ControlURL: vc.URL(), Identity: identity, MembershipID: membership, Announcements: sink,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = client.RunOnce(ctx, &recordingApplier{}) }()

	eventually(t, "all three states to apply", func() bool { return client.AppliedVersion() == 3 })
	eventually(t, "the announcement to be passed on", func() bool { return len(sink.seen()) > 0 })

	if got := sink.seen(); len(got) != 1 || got[0] != "https://moved.example" {
		t.Errorf("announcements passed on = %q, want only the one naming somewhere else", got)
	}
	if got := client.ControlURL(); got != vc.URL() {
		t.Errorf("the client moved itself to %q on an announcement; only the agent may decide that", got)
	}
}

// Taking an announcement back has to reach whoever is acting on it. An operator who announced
// the wrong host and corrected it would otherwise have a fleet that goes on trying the wrong
// one, and moves there the day it answers.
//
// Withdrawn by a delta, not only by a snapshot: a control plane restarted without the setting
// sends a current device an empty delta, and that is all it will ever send it in a quiet
// network.
func TestAWithdrawnAnnouncementIsPassedOnToo(t *testing.T) {
	const moved = "https://moved.example"
	for _, tc := range []struct {
		name  string
		after func(vc *verifyingControl) *meshpv1.ServerMessage
	}{
		{"by an empty delta", func(*verifyingControl) *meshpv1.ServerMessage { return deltaAt(1, 2, "") }},
		{"by a snapshot", func(*verifyingControl) *meshpv1.ServerMessage { return snapshotAt(2, "") }},
		// The operator's correction may be the address the device is already at.
		{"by announcing where the device already is", func(vc *verifyingControl) *meshpv1.ServerMessage {
			return deltaAt(1, 2, vc.URL())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity, membership, network := newDevice(t)
			vc := newVerifyingControl(t, identity, membership, network)
			vc.set(func(vc *verifyingControl) {
				vc.then = []*meshpv1.ServerMessage{snapshotAt(1, moved), tc.after(vc)}
			})

			sink := &recordingAnnouncements{}
			client := New(Options{
				ControlURL: vc.URL(), Identity: identity, MembershipID: membership, Announcements: sink,
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() { _ = client.RunOnce(ctx, &recordingApplier{}) }()

			eventually(t, "both states to be passed on", func() bool { return len(sink.seen()) >= 2 })
			if got := sink.seen(); len(got) != 2 || got[0] != moved || got[1] != "" {
				t.Errorf("announcements passed on = %q, want the address and then its withdrawal", got)
			}
		})
	}
}
