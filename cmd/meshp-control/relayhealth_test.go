package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/clock"
	"github.com/meshpnet/meshp/internal/relay"
	"github.com/meshpnet/meshp/internal/relayproto"
	"github.com/meshpnet/meshp/internal/relaytoken"
	"github.com/meshpnet/meshp/internal/session"
	"github.com/meshpnet/meshp/internal/store"
	"github.com/meshpnet/meshp/internal/testdb"
	"github.com/meshpnet/meshp/migrations"
)

type verifier struct{ public ed25519.PublicKey }

func (v verifier) Authenticate(token []byte) (relayproto.Key, string, error) {
	grant, err := relaytoken.Verify(v.public, token, time.Now())
	if err != nil {
		return relayproto.Key{}, "", err
	}
	return grant.Key, grant.Network(), nil
}

// aRelay runs a relay core on loopback, trusting public, with one device already on it.
func aRelay(t *testing.T, public ed25519.PublicKey, signer ed25519.PrivateKey) string {
	t.Helper()
	core, err := relay.New(relay.Config{
		Auth: verifier{public: public}, Clock: clock.System{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		in, out := make([]byte, 2048), make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(in)
			if err != nil {
				return
			}
			for _, o := range core.Handle(0, from, in[:n]) {
				if w, err := o.Frame.Encode(out); err == nil {
					_, _ = conn.WriteToUDPAddrPort(out[:w], o.To)
				}
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); wg.Wait() })

	// One device, so the count the control plane records is not the zero a relay nobody
	// has joined would give — which is also what a broken count would give.
	var key relayproto.Key
	key[0] = 0xD1
	var network [16]byte
	copy(network[:], "acme-network-id!")
	token, err := relaytoken.Issue(signer, key, network, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if out := core.Handle(0, netip.MustParseAddrPort("203.0.113.5:4000"), encode(t, relayproto.Frame{
		Type: relayproto.TypeHello, Key: key, Payload: token,
	})); len(out) != 1 || out[0].Frame.Type != relayproto.TypeWelcome {
		t.Fatalf("the device was not welcomed: %+v", out)
	}
	return conn.LocalAddr().String()
}

// What main starts is what reaches the relays (ADR-0018).
//
// Through run, the function main calls, with the configuration a deployment already has —
// MESHP_RELAYS and the signing key, nothing new. The assertion is on the one thing that exists
// only if all of it ran: a relay's own session count, written to the row every replica reads.
// Take checkRelays out of run and every other test of this feature still passes, because each
// of them builds the prober itself; this is the one that does not.
func TestTheControlPlaneRecordsWhatItsRelaysSay(t *testing.T) {
	url := testdb.URL(t, "relayhealth")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	emptyDatabase(t, ctx, url)

	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	addr := aRelay(t, public, signer)

	relays, err := session.ParseRelays("relay1=" + addr)
	if err != nil {
		t.Fatal(err)
	}

	running, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- run(running, slog.New(slog.NewTextHandler(io.Discard, nil)), runConfig{
			relays:          relays,
			relaySigningKey: signer,
			addr:            "127.0.0.1:0",
			databaseURL:     url,
			secretKey:       []byte("a-secret-key-for-this-test-only"),
		})
	}()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("the control plane did not stop cleanly: %v", err)
		}
	}()

	// A store of the test's own to read through, rather than reaching into run's.
	st, err := store.Open(ctx, store.DefaultConfig(url), migrations.FS, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	deadline := time.Now().Add(20 * time.Second)
	for {
		// Until run has migrated and synced, the relay may not be there yet; that is
		// waiting, not failing.
		listed, err := st.ListRelays(ctx)
		if err == nil && len(listed) == 1 && listed[0].LastSeenAt != nil {
			if listed[0].Sessions == nil || *listed[0].Sessions != 1 {
				t.Fatalf("the relay holds one device and the control plane recorded %v", listed[0].Sessions)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the control plane never recorded an answer from its relay: %+v (%v)", listed, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Without a signing key there is no credential to ask with, and nothing is asked: the relay
// stays unknown rather than being called down by a control plane that never tried.
func TestWithoutASigningKeyNothingIsAsked(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		checkRelays(context.Background(), slog.New(slog.DiscardHandler), nil, nil)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("checkRelays with no signing key did not return")
	}
}

func emptyDatabase(t *testing.T, ctx context.Context, url string) {
	t.Helper()
	st, err := store.Open(ctx, store.DefaultConfig(url), migrations.FS, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.Pool().Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		names = append(names, n)
	}
	rows.Close()
	for _, n := range names {
		if _, err := st.Pool().Exec(ctx, `DROP TABLE IF EXISTS "`+n+`" CASCADE`); err != nil {
			t.Fatal(err)
		}
	}
}

func encode(t *testing.T, f relayproto.Frame) []byte {
	t.Helper()
	buf := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
	n, err := f.Encode(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}
