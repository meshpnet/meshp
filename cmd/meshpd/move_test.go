package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/meshpnet/meshp/internal/agentapi"
	"github.com/meshpnet/meshp/internal/agentstate"
	"github.com/meshpnet/meshp/internal/controlurl"
	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/sessionclient"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// plane is a control plane that knows one device, and checks that it is that device.
//
// It has to be able to say no. Every guarantee these tests are about — a bad address never
// orphans a device, an announced one is adopted only after a handshake there — turns on the
// difference between a control plane that accepts this device's signature and one that does
// not, and a fake that accepted anything would let an agent that skipped the handshake pass.
type plane struct {
	srv *httptest.Server

	mu         sync.Mutex
	knows      bool
	identity   []byte
	membership uuid.UUID
	network    uuid.UUID
	announce   string
	issued     map[string]bool
	accepted   int
	refused    int
	open       int
	conns      map[*websocket.Conn]bool
}

func newPlane(t *testing.T, d device) *plane {
	t.Helper()
	p := &plane{
		knows: true, identity: d.identity.Public, membership: d.membership, network: d.network,
		issued: map[string]bool{}, conns: map[*websocket.Conn]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/session/challenge", func(w http.ResponseWriter, _ *http.Request) {
		challenge := make([]byte, 32)
		_, _ = rand.Read(challenge)
		p.mu.Lock()
		p.issued[string(challenge)] = true
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": base64.StdEncoding.EncodeToString(challenge)})
	})
	mux.HandleFunc("GET /api/v1/session", p.serve)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *plane) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	ctx := r.Context()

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

	p.mu.Lock()
	ok := p.knows && p.issued[string(hello.GetChallenge())] &&
		string(hello.GetIdentityPublicKey()) == string(p.identity) &&
		hello.GetMembershipId() == p.membership.String() &&
		keys.VerifyIdentity(hello.GetIdentityPublicKey(), hello.GetChallenge(), hello.GetChallengeSignature()) == nil
	delete(p.issued, string(hello.GetChallenge()))
	if !ok {
		p.refused++
		p.mu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}
	p.accepted++
	p.open++
	p.conns[conn] = true
	announce := p.announce
	network := p.network.String()
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.open--
		delete(p.conns, conn)
		p.mu.Unlock()
	}()

	out := []*meshpv1.ServerMessage{{Payload: &meshpv1.ServerMessage_Hello{Hello: &meshpv1.ServerHello{
		SessionId: uuid.NewString(), MembershipId: p.membership.String(), NetworkId: network,
	}}}}
	state := &meshpv1.StateDelta{FromVersion: 0, ToVersion: 1}
	if announce != "" {
		state.ControlPlane = &meshpv1.ControlPlane{Url: announce}
	}
	out = append(out, &meshpv1.ServerMessage{Payload: &meshpv1.ServerMessage_StateDelta{StateDelta: state}})
	for _, m := range out {
		encoded, _ := proto.Marshal(m)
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

func (p *plane) URL() string { return p.srv.URL }

func (p *plane) set(f func(*plane)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

// restart ends every session, as a control plane going away does. By hand, because httptest
// stops tracking a connection once it is upgraded.
func (p *plane) restart() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for conn := range p.conns {
		_ = conn.CloseNow()
	}
}

func (p *plane) counts() (accepted, refused, open int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepted, p.refused, p.open
}

// device is what a test enrols: a real identity, so it can sign.
type device struct {
	identity   keys.Identity
	membership uuid.UUID
	network    uuid.UUID
}

func newTestDevice(t *testing.T) device {
	t.Helper()
	identity, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return device{identity: identity, membership: uuid.New(), network: uuid.New()}
}

// enrolledAt writes the state a device has after joining a control plane at controlURL.
func enrolledAt(t *testing.T, d device, controlURL string) string {
	t.Helper()
	dir := t.TempDir()
	state := &agentstate.State{Memberships: []agentstate.Membership{{
		MembershipID:        d.membership,
		NetworkID:           d.network,
		DeviceID:            uuid.New(),
		ControlURL:          controlURL,
		InterfaceName:       "meshp0",
		WireGuardPublicKey:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
		WireGuardPrivateKey: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=",
		JoinedAt:            time.Now().UTC(),
	}}}
	state.SetIdentity(d.identity)
	if err := agentstate.Save(dir, state); err != nil {
		t.Fatalf("writing state: %v", err)
	}
	return dir
}

// agentOn starts a daemon's agent on dir, the way main does, minus the data plane.
//
// The data plane is switched off by spending the once-guards before anything else can: a test
// that created a WireGuard interface on whatever machine it ran on would be a test nobody can
// run, and nothing a move does goes through it. What is under test — the session, the state
// file, the socket handler — is constructed exactly as the daemon constructs it.
func agentOn(t *testing.T, dir string) (*agent, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	a := newAgent(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), dir, 0)
	a.linkOnce.Do(func() {})
	a.filterOnce.Do(func() {})
	a.lockOnce.Do(func() {})
	a.systemResolverOnce.Do(func() {})
	if err := a.load(); err != nil {
		t.Fatalf("loading: %v", err)
	}
	return a, cancel
}

// onDisk is the control URL the state file holds, which is what the next start will use.
func onDisk(t *testing.T, dir string) string {
	t.Helper()
	state, err := agentstate.Load(dir)
	if err != nil {
		t.Fatalf("reading state: %v", err)
	}
	return state.Memberships[0].ControlURL
}

// inUse is the address the running session is connected to, or trying to be.
func inUse(t *testing.T, a *agent, membership uuid.UUID) string {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	handle, ok := a.running[membership]
	if !ok {
		t.Fatal("no session is running for this membership")
	}
	return handle.client.ControlURL()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func sessionOpen(p *plane) func() bool {
	return func() bool { _, _, open := p.counts(); return open == 1 }
}

// The guarantee the issue asks for, from the command on the device: whatever is wrong with the
// new address, the device keeps the old one — on disk, so a restart does not strand it, and in
// use, so the session it has is not given up for one it cannot get.
//
// Each case is a way an address can be wrong that a person might plausibly type, and only the
// first can be told without asking the network. The rest are why the address is verified with
// a real handshake before it is written: they answer, or resolve, or are well formed, and
// would each have orphaned the device.
func TestABadNewAddressNeverOrphansTheDevice(t *testing.T) {
	d := newTestDevice(t)

	stranger := newTestDevice(t)
	stranger.membership, stranger.network = d.membership, d.network

	otherNetwork := d
	otherNetwork.network = uuid.New()

	for _, tc := range []struct {
		name   string
		target func(t *testing.T) string
		// refused is whether the failure is a control plane saying no, as opposed to nothing
		// being there to ask. The difference is what the person at the terminal does next.
		refused bool
	}{
		{"not a control URL at all", func(*testing.T) string { return "http://control.example.com" }, false},
		{"nothing answering there", func(*testing.T) string { return "http://127.0.0.1:1" }, false},
		{"a control plane that does not know this device", func(t *testing.T) string {
			return newPlane(t, stranger).URL()
		}, true},
		{"a control plane that puts it in another network", func(t *testing.T) string {
			return newPlane(t, otherNetwork).URL()
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := newPlane(t, d)
			dir := enrolledAt(t, d, old.URL())
			a, _ := agentOn(t, dir)
			a.startAll()
			eventually(t, "a session at the current address", sessionOpen(old))

			target := tc.target(t)
			_, err := a.SetControlURL(t.Context(), agentapi.SetControlURLRequest{ControlURL: target})
			if err == nil {
				t.Fatalf("moving to %s succeeded", target)
			}
			if tc.refused && !errors.Is(err, sessionclient.ErrRefused) {
				t.Errorf("the error does not say the control plane refused this device: %v", err)
			}
			if !strings.Contains(err.Error(), old.URL()) && !errors.Is(err, controlurl.ErrInvalid) {
				t.Errorf("the error does not say which address is still in use: %v", err)
			}

			if got := onDisk(t, dir); got != old.URL() {
				t.Fatalf("the state file now holds %s; the next start would use an address that "+
					"cannot configure this device", got)
			}
			if got := inUse(t, a, d.membership); got != old.URL() {
				t.Errorf("the running session moved to %s", got)
			}
			if _, _, open := old.counts(); open != 1 {
				t.Errorf("the session at the current address was given up (%d open)", open)
			}

			// And a restart, which is what reads the file.
			again, _ := agentOn(t, dir)
			status, err := again.Status(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got := status.Memberships[0].ControlURL; got != old.URL() {
				t.Errorf("after a restart this device reaches its control plane at %s", got)
			}
		})
	}
}

// And the case it exists for. A control plane that knows this device holds a session for it,
// so the address is written down, the running session goes there, and a restart keeps it.
func TestAVerifiedAddressIsAdoptedAndSurvivesARestart(t *testing.T) {
	d := newTestDevice(t)
	old, moved := newPlane(t, d), newPlane(t, d)
	dir := enrolledAt(t, d, old.URL())

	a, stop := agentOn(t, dir)
	a.startAll()
	eventually(t, "a session at the current address", sessionOpen(old))

	res, err := a.SetControlURL(t.Context(), agentapi.SetControlURLRequest{ControlURL: moved.URL()})
	if err != nil {
		t.Fatalf("moving to a control plane that knows this device: %v", err)
	}
	if len(res.Memberships) != 1 || !res.Memberships[0].Changed || res.Memberships[0].From != old.URL() {
		t.Errorf("response = %+v", res)
	}
	if got := onDisk(t, dir); got != moved.URL() {
		t.Fatalf("the state file holds %s; the move would be undone by a restart", got)
	}

	eventually(t, "the running session to follow", func() bool {
		_, _, atOld := old.counts()
		_, _, atNew := moved.counts()
		return atOld == 0 && atNew == 1
	})

	// A restart: a different agent on the same directory.
	stop()
	acceptedBefore, _, _ := old.counts()
	again, _ := agentOn(t, dir)
	again.startAll()
	eventually(t, "a session at the new address after a restart", sessionOpen(moved))
	if accepted, _, _ := old.counts(); accepted != acceptedBefore {
		t.Error("after a restart the device went back to the old address")
	}
}

// Moving every membership is only right when they share one control plane. A device in two
// deployments that moved both because one of them did would point a membership at a control
// plane that has never heard of it.
func TestAMoveMustNameTheNetworkWhenTheDeviceHasTwoControlPlanes(t *testing.T) {
	d := newTestDevice(t)
	dir := enrolledAt(t, d, "https://one.example.com")
	state, err := agentstate.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	second := state.Memberships[0]
	second.MembershipID, second.NetworkID, second.ControlURL = uuid.New(), uuid.New(), "https://two.example.com"
	state.AddMembership(second)
	if err := agentstate.Save(dir, state); err != nil {
		t.Fatal(err)
	}
	a, _ := agentOn(t, dir)

	_, err = a.SetControlURL(t.Context(), agentapi.SetControlURLRequest{ControlURL: "https://three.example.com"})
	if err == nil || !strings.Contains(err.Error(), "--network") {
		t.Fatalf("an ambiguous move = %v, want a refusal that says to name the network", err)
	}

	_, err = a.SetControlURL(t.Context(), agentapi.SetControlURLRequest{
		ControlURL: "https://three.example.com", NetworkID: uuid.New(),
	})
	if err == nil || !strings.Contains(err.Error(), "not in network") {
		t.Errorf("a move naming a network this device is not in = %v", err)
	}
}

// The half that works for a fleet, and the half the security question is about. An address
// the control plane announces is not written down, and not used, until this device has held an
// authenticated session there. Until then it stays where it is and keeps trying.
func TestAnAnnouncedAddressIsAdoptedOnlyAfterAHandshakeThere(t *testing.T) {
	d := newTestDevice(t)
	old, announced := newPlane(t, d), newPlane(t, d)
	// Up, and not yet serving this deployment: the order an operator moving a control plane
	// might reasonably do things in.
	announced.set(func(p *plane) { p.knows = false })
	old.set(func(p *plane) { p.announce = announced.URL() })

	dir := enrolledAt(t, d, old.URL())
	a, stop := agentOn(t, dir)
	// Minutes in production. Set on this agent before anything starts, rather than on a
	// package variable a goroutine from another agent might be reading.
	a.moveRetryMin, a.moveRetryMax = 20*time.Millisecond, 50*time.Millisecond
	a.startAll()

	// Tried, refused, and tried again on its own timer — no further state needed.
	eventually(t, "the announced address to be tried more than once", func() bool {
		_, refused, _ := announced.counts()
		return refused >= 2
	})
	if got := onDisk(t, dir); got != old.URL() {
		t.Fatalf("an announced address was written down before a session there succeeded: %s", got)
	}
	if got := inUse(t, a, d.membership); got != old.URL() {
		t.Fatalf("the session moved to an announced address before a session there succeeded: %s", got)
	}
	if _, _, open := old.counts(); open != 1 {
		t.Error("the session at the current address was given up while the new one was refusing")
	}
	status, err := a.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if m := status.Memberships[0]; m.ControlURLAnnounced != announced.URL() || m.ControlURLRefusal == "" {
		t.Errorf("status does not say a move is pending and why it has not happened: announced=%q refusal=%q",
			m.ControlURLAnnounced, m.ControlURLRefusal)
	}

	// The new control plane starts serving this deployment.
	announced.set(func(p *plane) { p.knows = true })

	eventually(t, "the device to move", func() bool { return onDisk(t, dir) == announced.URL() })
	eventually(t, "the running session to follow", func() bool {
		_, _, atOld := old.counts()
		_, _, atNew := announced.counts()
		return atOld == 0 && atNew == 1
	})
	status, err = a.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if m := status.Memberships[0]; m.ControlURL != announced.URL() || m.ControlURLAnnounced != "" {
		t.Errorf("after the move status says control=%q announced=%q", m.ControlURL, m.ControlURLAnnounced)
	}

	stop()
	again, _ := agentOn(t, dir)
	again.startAll()
	eventually(t, "a session at the announced address after a restart", sessionOpen(announced))
}

// An announcement taken back stops being acted on. The operator announced the wrong host, or
// changed their mind, and restarted the control plane without the setting: a device still
// retrying would move the day that host answered, long after anybody was asking it to.
func TestAWithdrawnAnnouncementIsNoLongerTried(t *testing.T) {
	d := newTestDevice(t)
	old, mistaken := newPlane(t, d), newPlane(t, d)
	mistaken.set(func(p *plane) { p.knows = false })
	old.set(func(p *plane) { p.announce = mistaken.URL() })

	dir := enrolledAt(t, d, old.URL())
	a, _ := agentOn(t, dir)
	a.moveRetryMin, a.moveRetryMax = 20*time.Millisecond, 50*time.Millisecond
	a.startAll()
	eventually(t, "the announced address to be tried more than once", func() bool {
		_, refused, _ := mistaken.counts()
		return refused >= 2
	})

	// Restarted without it. The device reconnects by itself and is sent a state that no
	// longer names the address.
	old.set(func(p *plane) { p.announce = "" })
	old.restart()
	eventually(t, "status to stop reporting a pending move", func() bool {
		status, err := a.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return status.Memberships[0].ControlURLAnnounced == ""
	})

	// It answers now, and would accept this device. An attempt already under way when the
	// withdrawal landed is allowed to finish, so the count is taken once that has had time to.
	time.Sleep(200 * time.Millisecond)
	_, before, _ := mistaken.counts()
	mistaken.set(func(p *plane) { p.knows = true })
	time.Sleep(500 * time.Millisecond) // ten times the longest retry
	if accepted, refused, _ := mistaken.counts(); accepted != 0 || refused != before {
		t.Errorf("a withdrawn address was tried again: %d accepted, %d refused after %d", accepted, refused, before)
	}
	if got := onDisk(t, dir); got != old.URL() {
		t.Errorf("the device moved to an address nobody is announcing any more: %s", got)
	}
}

// An announcement arrives over the network, so it may not remove the server authentication on
// the channel that configures this device. Refused without a connection being attempted, and
// not retried: waiting will not make it acceptable.
func TestAnAnnouncementCannotTakeTLSAway(t *testing.T) {
	d := newTestDevice(t)
	dir := enrolledAt(t, d, "https://127.0.0.1:1")
	a, _ := agentOn(t, dir)

	target := newPlane(t, d) // would accept, if asked
	err := a.followAnnouncement(t.Context(), d.membership, target.URL())
	if !errors.Is(err, errWillNotMove) {
		t.Fatalf("an announcement replacing https with plaintext = %v, want errWillNotMove", err)
	}
	if accepted, refused, _ := target.counts(); accepted+refused != 0 {
		t.Error("the plaintext address was contacted before being refused")
	}
	if got := onDisk(t, dir); got != "https://127.0.0.1:1" {
		t.Errorf("the state file now holds %s", got)
	}
}
