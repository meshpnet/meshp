package relayhealth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/clock"
	"github.com/meshpnet/meshp/internal/relay"
	"github.com/meshpnet/meshp/internal/relayproto"
	"github.com/meshpnet/meshp/internal/relaytoken"
	"github.com/meshpnet/meshp/internal/store"
)

// These drive a real relay core over a real socket: the question this package asks has to be
// one internal/relay answers, and a fake relay here would only show the two halves agree
// with a third thing.

// verifier is the relay's side of the trust, as cmd/meshp-relay builds it.
type verifier struct{ public ed25519.PublicKey }

func (v verifier) Authenticate(token []byte) (relayproto.Key, string, error) {
	grant, err := relaytoken.Verify(v.public, token, time.Now())
	if err != nil {
		return relayproto.Key{}, "", err
	}
	return grant.Key, grant.Network(), nil
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// serveUDP answers datagrams on conn with whatever handle returns, until the socket closes.
func serveUDP(t *testing.T, conn *net.UDPConn, handle func(from *net.UDPAddr, datagram []byte) [][]byte) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		in := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(in)
			if err != nil {
				return
			}
			for _, reply := range handle(from, in[:n]) {
				_, _ = conn.WriteToUDP(reply, from)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); wg.Wait() })
}

func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// startRelay runs a relay that trusts public, and returns its address.
func startRelay(t *testing.T, public ed25519.PublicKey) (string, *relay.Server) {
	t.Helper()
	srv, err := relay.New(relay.Config{
		Auth: verifier{public: public}, Clock: clock.System{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := listen(t)
	serveUDP(t, conn, func(from *net.UDPAddr, datagram []byte) [][]byte {
		var replies [][]byte
		for _, o := range srv.Handle(0, from.AddrPort(), datagram) {
			buf := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
			n, err := o.Frame.Encode(buf)
			if err != nil {
				t.Errorf("the relay produced an unencodable frame: %v", err)
				continue
			}
			replies = append(replies, buf[:n])
		}
		return replies
	})
	return conn.LocalAddr().String(), srv
}

// silentEndpoint reads and never answers, which is what a relay older than the question does
// with it — it fails to decode type 8 and drops it — and what a filtered port does too.
func silentEndpoint(t *testing.T) string {
	t.Helper()
	conn := listen(t)
	serveUDP(t, conn, func(*net.UDPAddr, []byte) [][]byte { return nil })
	return conn.LocalAddr().String()
}

// joinAgent says hello to a relay as a device on a network, and waits to be welcomed.
func joinAgent(t *testing.T, signer ed25519.PrivateKey, relayAddr string, k byte) {
	t.Helper()
	var key relayproto.Key
	for i := range key {
		key[i] = k
	}
	var network [16]byte
	copy(network[:], "acme-network-id!")
	token, err := relaytoken.Issue(signer, key, network, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	raddr, err := net.ResolveUDPAddr("udp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	buf := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
	n, err := relayproto.Frame{Type: relayproto.TypeHello, Key: key, Payload: token}.Encode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buf[:n]); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("agent %d was never welcomed: %v", k, err)
	}
	if f, err := relayproto.Decode(buf[:n]); err != nil || f.Type != relayproto.TypeWelcome {
		t.Fatalf("agent %d got %v (%v), want a welcome", k, f.Type, err)
	}
}

func request(t *testing.T, signer ed25519.PrivateKey) Request {
	t.Helper()
	var key relayproto.Key
	key[0] = 0xC0
	req, err := NewRequest(signer, key, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	req.Timeout = time.Second
	return req
}

// A relay counts the agents it holds and says so, and the question is not one of them.
func TestARelayAnswersWithTheSessionsItHolds(t *testing.T) {
	pub, priv := keypair(t)
	addr, srv := startRelay(t, pub)
	ctx := context.Background()

	status, err := Ask(ctx, []string{addr}, request(t, priv))
	if err != nil {
		t.Fatalf("an idle relay did not answer: %v", err)
	}
	if status.Sessions != 0 {
		t.Errorf("an idle relay reports %d sessions", status.Sessions)
	}

	joinAgent(t, priv, addr, 1)
	joinAgent(t, priv, addr, 2)

	status, err = Ask(ctx, []string{addr}, request(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	if status.Sessions != 2 {
		t.Errorf("two agents joined and the relay reports %d sessions", status.Sessions)
	}
	if got := srv.Stats().Sessions; got != 2 {
		t.Errorf("asking left the relay holding %d sessions, want the 2 agents", got)
	}
}

// Endpoints are tried in order and the first answer wins: a relay listening on a port the
// control plane cannot reach is still up if another of its ports answers.
func TestAFilteredPortDoesNotMakeARelayLookDown(t *testing.T) {
	pub, priv := keypair(t)
	addr, _ := startRelay(t, pub)

	if _, err := Ask(context.Background(), []string{silentEndpoint(t), addr}, request(t, priv)); err != nil {
		t.Errorf("a relay whose second port answers was not reached: %v", err)
	}
}

// A relay older than the question drops it unread. That is no answer, and must be reported as
// no answer — never as an empty relay.
func TestARelayThatDoesNotAnswerIsNotEmpty(t *testing.T) {
	_, priv := keypair(t)
	status, err := Ask(context.Background(), []string{silentEndpoint(t)}, request(t, priv))
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("a relay that never answered gave %v, %+v; want ErrNoAnswer", err, status)
	}
}

// A relay configured with somebody else's public key refuses the question, and that is
// reported as a refusal: it is the misconfiguration that would refuse every agent too, and it
// must not be confused with the relay being unreachable.
func TestARelayWithTheWrongKeyRefuses(t *testing.T) {
	otherPub, _ := keypair(t)
	_, priv := keypair(t)
	addr, srv := startRelay(t, otherPub)

	if _, err := Ask(context.Background(), []string{addr}, request(t, priv)); !errors.Is(err, ErrRefused) {
		t.Errorf("a relay holding the wrong key gave %v, want ErrRefused", err)
	}
	if got := srv.Stats().StatusRefused; got != 1 {
		t.Errorf("the relay counted %d refusals", got)
	}
}

// An answer is only an answer to the question that was asked. Something on the path replying
// with a status of its own — zero sessions, say — must not be taken for the relay's.
func TestAnAnswerToSomebodyElsesQuestionIsIgnored(t *testing.T) {
	_, priv := keypair(t)
	conn := listen(t)
	serveUDP(t, conn, func(_ *net.UDPAddr, datagram []byte) [][]byte {
		frame, err := relayproto.Decode(datagram)
		if err != nil || frame.Type != relayproto.TypeStatus {
			return nil
		}
		req, err := relayproto.ParseStatusRequest(frame.Payload)
		if err != nil {
			return nil
		}
		wrong := req.Nonce
		wrong[0] ^= 0xFF
		buf := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
		n, _ := relayproto.Frame{
			Type:    relayproto.TypeStatusReply,
			Payload: relayproto.Status{Nonce: wrong, Sessions: 0}.Encode(),
		}.Encode(buf)
		return [][]byte{buf[:n]}
	})

	if status, err := Ask(context.Background(), []string{conn.LocalAddr().String()}, request(t, priv)); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a reply with another question's nonce was accepted: %+v, %v", status, err)
	}
}

// memory is a Recorder for the loop, with the store's only-forward rule.
type memory struct {
	mu     sync.Mutex
	relays []store.Relay
}

func (m *memory) ListRelays(context.Context) ([]store.Relay, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]store.Relay(nil), m.relays...), nil
}

func (m *memory) RecordRelaySeen(_ context.Context, slug string, at time.Time, sessions int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.relays {
		r := &m.relays[i]
		if r.Slug != slug || (r.LastSeenAt != nil && !r.LastSeenAt.Before(at)) {
			continue
		}
		r.LastSeenAt, r.Sessions = &at, &sessions
		return true, nil
	}
	return false, nil
}

func (m *memory) get(slug string) store.Relay {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		if r.Slug == slug {
			return r
		}
	}
	return store.Relay{}
}

// One round writes down what each relay said, and nothing for one that said nothing — so the
// silent relay goes from up to silent by time passing, never because one replica that cannot
// reach it overruled another that can.
func TestARoundRecordsWhatEachRelaySaid(t *testing.T) {
	pub, priv := keypair(t)
	addr, _ := startRelay(t, pub)
	joinAgent(t, priv, addr, 1)

	wrongPub, _ := keypair(t)
	misconfigured, _ := startRelay(t, wrongPub)

	rec := &memory{relays: []store.Relay{
		{Slug: "up", State: store.RelayDraining, Endpoints: []string{addr}},
		{Slug: "old", State: store.RelayActive, Endpoints: []string{silentEndpoint(t)}},
		{Slug: "wrong-key", State: store.RelayActive, Endpoints: []string{misconfigured}},
	}}
	var logged bytes.Buffer
	p, err := NewProber(Config{
		Store: rec, Signer: priv, Timeout: time.Second,
		Log: slog.New(slog.NewTextHandler(&logged, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Round(context.Background())

	up := rec.get("up")
	if up.LastSeenAt == nil || up.Sessions == nil || *up.Sessions != 1 {
		t.Errorf("the answering relay was recorded as seen %v holding %v, want 1 session", up.LastSeenAt, up.Sessions)
	}
	if j := Judge(up, time.Now()); j.Drained == nil || *j.Drained {
		t.Errorf("a draining relay holding a session was judged drained=%s", describe(j.Drained))
	}
	for _, slug := range []string{"old", "wrong-key"} {
		if r := rec.get(slug); r.LastSeenAt != nil || r.Sessions != nil {
			t.Errorf("relay %q never answered and was recorded as seen %v holding %v", slug, r.LastSeenAt, r.Sessions)
		}
	}
	if !bytes.Contains(logged.Bytes(), []byte("MESHP_RELAY_ISSUER_KEY")) {
		t.Errorf("a relay refusing this control plane was not explained in the log:\n%s", logged.String())
	}
}

// Run asks at once rather than after the first interval — a control plane that has just
// started should not spend fifteen seconds calling every relay unknown — and keeps asking
// until it is stopped.
func TestRunAsksAtOnceAndStopsWhenAsked(t *testing.T) {
	pub, priv := keypair(t)
	addr, _ := startRelay(t, pub)
	rec := &memory{relays: []store.Relay{{Slug: "relay1", State: store.RelayActive, Endpoints: []string{addr}}}}

	p, err := NewProber(Config{Store: rec, Signer: priv, Interval: time.Hour, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for rec.get("relay1").LastSeenAt == nil {
		if time.Now().After(deadline) {
			t.Fatal("an hour-long interval and nothing asked yet: Run waited for its first tick")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop when its context ended")
	}
}

// A prober that could not sign would ask nothing and report nothing, which reads exactly like
// every relay being down. It refuses to exist instead.
func TestAProberNeedsAStoreAndAKey(t *testing.T) {
	_, priv := keypair(t)
	if _, err := NewProber(Config{Signer: priv}); err == nil {
		t.Error("a prober with nowhere to record was created")
	}
	if _, err := NewProber(Config{Store: &memory{}, Signer: priv[:10]}); err == nil {
		t.Error("a prober with a truncated signing key was created")
	}
}

// A relay with no endpoints is not a relay anything can reach, and asking it is no answer.
func TestARelayWithNoEndpointsHasNotAnswered(t *testing.T) {
	_, priv := keypair(t)
	if _, err := Ask(context.Background(), nil, request(t, priv)); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("asking nowhere gave %v, want ErrNoAnswer", err)
	}
}
