package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/clock"
	"github.com/meshpnet/meshp/internal/relay"
	"github.com/meshpnet/meshp/internal/relayhealth"
	"github.com/meshpnet/meshp/internal/relayproto"
	"github.com/meshpnet/meshp/internal/relaytoken"
)

type listedRelay struct {
	Relay      string   `json:"relay"`
	Endpoints  []string `json:"endpoints"`
	State      string   `json:"state"`
	Health     string   `json:"health"`
	LastSeenAt *string  `json:"last_seen_at"`
	Sessions   *int     `json:"sessions"`
	Drained    *bool    `json:"drained"`
	Faults     []Fault  `json:"faults"`
}

type relayListing struct {
	AsOf       time.Time     `json:"as_of"`
	FaultCount int           `json:"fault_count"`
	Relays     []listedRelay `json:"relays"`

	// raw is the response as text, for asserting a field is present and null rather than
	// absent — a distinction a struct with pointers cannot see.
	raw string
}

func (l relayListing) get(t *testing.T, slug string) listedRelay {
	t.Helper()
	for _, r := range l.Relays {
		if r.Relay == slug {
			return r
		}
	}
	t.Fatalf("relay %q is not in the listing", slug)
	return listedRelay{}
}

func (h *harness) relays() relayListing {
	h.t.Helper()
	resp := h.get("/api/v1/relays")
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("listing relays: %d %s", resp.StatusCode, raw)
	}
	var out relayListing
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatal(err)
	}
	out.raw = string(raw)
	return out
}

func (h *harness) setRelayState(slug, state string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPut, h.server.URL+"/api/v1/relays/"+slug+"/state",
		strings.NewReader(`{"state":"`+state+`"}`))
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("setting %s to %s: %d", slug, state, resp.StatusCode)
	}
}

func (h *harness) configureRelays(relays map[string][]string) {
	h.t.Helper()
	if err := h.store.SyncRelaysFromConfig(h.ctx, relays); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) relaySaid(slug string, ago time.Duration, sessions int) {
	h.t.Helper()
	if _, err := h.store.RecordRelaySeen(h.ctx, slug, h.clk.Now().Add(-ago), sessions); err != nil {
		h.t.Fatal(err)
	}
}

// The listing answers the two questions #128 left open — is each relay up, and has a drained
// one emptied — for every case a deployment can be in, against the server's clock.
func TestTheRelaysListingSaysWhetherEachIsUpAndWhetherADrainHasFinished(t *testing.T) {
	h := newHarness(t)
	h.configureRelays(map[string][]string{
		"busy":       {"busy.example:3478"},
		"emptied":    {"emptied.example:3478"},
		"serving":    {"serving.example:3478"},
		"silent":     {"silent.example:3478"},
		"stale-zero": {"stale-zero.example:3478"},
		"old":        {"old.example:3478"},
	})
	for _, slug := range []string{"busy", "emptied", "stale-zero", "old"} {
		h.setRelayState(slug, "draining")
	}

	h.relaySaid("busy", 5*time.Second, 2)
	h.relaySaid("emptied", 5*time.Second, 0)
	h.relaySaid("serving", 5*time.Second, 7)
	h.relaySaid("silent", 10*time.Minute, 7)
	h.relaySaid("stale-zero", 10*time.Minute, 0)
	// "old" never answers: a relay older than the control plane drops the question.

	listing := h.relays()

	if !listing.AsOf.Equal(h.clk.Now()) {
		t.Errorf("as_of is %s, want the server's clock %s", listing.AsOf, h.clk.Now())
	}

	busy := listing.get(t, "busy")
	if busy.Health != "up" || busy.Sessions == nil || *busy.Sessions != 2 {
		t.Errorf("busy: health %s, sessions %v; want up with 2", busy.Health, busy.Sessions)
	}
	if busy.Drained == nil || *busy.Drained {
		t.Errorf("busy: a draining relay with 2 live sessions reads drained=%v", busy.Drained)
	}

	emptied := listing.get(t, "emptied")
	if emptied.Health != "up" || emptied.Drained == nil || !*emptied.Drained {
		t.Errorf("emptied: health %s drained %v; want up and drained", emptied.Health, emptied.Drained)
	}

	serving := listing.get(t, "serving")
	if serving.Health != "up" || serving.Drained == nil || *serving.Drained || len(serving.Faults) != 0 {
		t.Errorf("serving: health %s drained %v faults %v; want up, not drained, no faults",
			serving.Health, serving.Drained, serving.Faults)
	}

	silent := listing.get(t, "silent")
	if silent.Health == "up" {
		t.Error("silent: a relay unheard from for ten minutes reads as up")
	}
	if silent.Health != "silent" {
		t.Errorf("silent: health %s, want silent", silent.Health)
	}
	if silent.Sessions != nil {
		t.Errorf("silent: reports %d sessions, which it has not said for ten minutes", *silent.Sessions)
	}
	if len(silent.Faults) != 1 || silent.Faults[0].Code != "relay_silent" ||
		!strings.Contains(silent.Faults[0].Message, "10m0s") {
		t.Errorf("silent: faults %+v, want one relay_silent saying how long", silent.Faults)
	}
	if silent.LastSeenAt == nil {
		t.Error("silent: last_seen_at was dropped; how long ago it answered is the useful fact")
	}

	stale := listing.get(t, "stale-zero")
	if stale.Drained != nil {
		t.Errorf("stale-zero: drained=%v on the strength of an answer ten minutes old", *stale.Drained)
	}
	if len(stale.Faults) != 0 {
		t.Errorf("stale-zero: a draining relay going quiet is a fault: %+v", stale.Faults)
	}

	old := listing.get(t, "old")
	if old.Health != "unknown" || old.LastSeenAt != nil || old.Sessions != nil || old.Drained != nil {
		t.Errorf("old: %+v; want unknown with nothing known", old)
	}
	if len(old.Faults) != 0 {
		t.Errorf("old: a relay that predates the question reads as a fault: %+v", old.Faults)
	}

	if listing.FaultCount != 1 {
		t.Errorf("fault_count %d, want 1 (the silent relay agents are still told about)", listing.FaultCount)
	}

	// Unknown is said, not left out: a consumer that met a missing count would read zero.
	for _, field := range []string{`"sessions":null`, `"drained":null`, `"last_seen_at":null`} {
		if !strings.Contains(listing.raw, field) {
			t.Errorf("the listing has no %s; an unknown must be sent as null rather than omitted", field)
		}
	}
}

// Time passing turns up into silent without anything being written: silence is the absence of
// a newer answer, so a relay that stops answering stops being up on its own.
func TestARelayStopsBeingUpWhenItStopsAnswering(t *testing.T) {
	h := newHarness(t)
	h.configureRelays(map[string][]string{"relay1": {"relay1.example:3478"}})
	h.setRelayState("relay1", "draining")
	h.relaySaid("relay1", 0, 0)

	if r := h.relays().get(t, "relay1"); r.Health != "up" || r.Drained == nil || !*r.Drained {
		t.Fatalf("just answered with zero: health %s drained %v", r.Health, r.Drained)
	}

	h.clk.Advance(relayhealth.SilentAfter + time.Second)
	r := h.relays().get(t, "relay1")
	if r.Health == "up" {
		t.Error("a relay silent for longer than the threshold still reads as up")
	}
	if r.Drained != nil {
		t.Errorf("a relay nobody has heard from in %s reads drained=%v", relayhealth.SilentAfter, *r.Drained)
	}
}

// --- through a real relay ---------------------------------------------------------------------

type tokenVerifier struct{ public ed25519.PublicKey }

func (v tokenVerifier) Authenticate(token []byte) (relayproto.Key, string, error) {
	grant, err := relaytoken.Verify(v.public, token, time.Now())
	if err != nil {
		return relayproto.Key{}, "", err
	}
	return grant.Key, grant.Network(), nil
}

// runRelay serves a relay core on a loopback socket and returns its address.
func runRelay(t *testing.T, srv *relay.Server) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		in := make([]byte, 2048)
		out := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(in)
			if err != nil {
				return
			}
			for _, o := range srv.Handle(0, from, in[:n]) {
				if w, err := o.Frame.Encode(out); err == nil {
					_, _ = conn.WriteToUDPAddrPort(out[:w], o.To)
				}
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); wg.Wait() })
	return conn.LocalAddr().String()
}

// hello joins a relay as a device and waits for the welcome.
func hello(t *testing.T, signer ed25519.PrivateKey, addr string) {
	t.Helper()
	var key relayproto.Key
	key[0] = 0xA1
	var network [16]byte
	copy(network[:], "acme-network-id!")
	token, err := relaytoken.Issue(signer, key, network, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	buf := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
	n, _ := relayproto.Frame{Type: relayproto.TypeHello, Key: key, Payload: token}.Encode(buf)
	if _, err := conn.Write(buf[:n]); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("the agent was never welcomed: %v", err)
	}
}

// The whole of #128's remaining half, through every piece that ships: a relay counting its own
// sessions, the control plane asking it with a credential it signs and the relay verifies, the
// answer written where every replica can read it, and the listing an operator polls while a
// drain runs. A draining relay is not called drained while a device is still on it, and is
// once the relay itself has let the last one go.
func TestADrainIsSeenToFinishThroughARealRelay(t *testing.T) {
	h := newHarness(t)

	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relayClock := clock.NewFake()
	core, err := relay.New(relay.Config{
		Auth: tokenVerifier{public: public}, Clock: relayClock,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := runRelay(t, core)

	h.configureRelays(map[string][]string{"relay1": {addr}})

	// The prober signs with its clock and the relay verifies against the real one, as two
	// machines would. The harness's clock starts at a fixed instant in the past, so it is
	// brought to the present first or every question would carry an expired credential.
	h.clk.Set(time.Now())
	prober, err := relayhealth.NewProber(relayhealth.Config{
		Store: h.store, Signer: signer, Clock: h.clk, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()

	hello(t, signer, addr)
	h.setRelayState("relay1", "draining")

	// Before anybody asks, nothing is known — and in particular the relay is not empty.
	if r := h.relays().get(t, "relay1"); r.Health != "unknown" || r.Drained != nil {
		t.Fatalf("before any question: health %s drained %v", r.Health, r.Drained)
	}

	prober.Round(ctx)
	r := h.relays().get(t, "relay1")
	if r.Health != "up" {
		t.Fatalf("a relay that answered reads as %s", r.Health)
	}
	if r.Sessions == nil || *r.Sessions != 1 {
		t.Fatalf("the relay holds one device and the listing says %v", r.Sessions)
	}
	if r.Drained == nil || *r.Drained {
		t.Fatalf("a draining relay with a device still on it reads drained=%v", r.Drained)
	}

	// The device moves away and goes quiet. The relay forgets it once its idle window has
	// passed, and only then does the next answer say zero.
	relayClock.Advance(relay.DefaultIdle + time.Second)
	h.clk.Advance(relayhealth.Interval)
	prober.Round(ctx)

	r = h.relays().get(t, "relay1")
	if r.Sessions == nil || *r.Sessions != 0 || r.Drained == nil || !*r.Drained {
		t.Errorf("after the last device left: sessions %v drained %v; want 0 and drained", r.Sessions, r.Drained)
	}
}
