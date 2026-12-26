// Package relayhealth is how the control plane learns whether each relay is up, and how many
// sessions it holds (ADR-0036).
//
// The control plane asks; relays do not check in. Trust already runs in that direction — the
// control plane signs a capability and the relay verifies it (ADR-0016) — so the question is
// authenticated with what both ends hold today, and neither needs configuring to answer it:
// the control plane already knows every relay's endpoints from MESHP_RELAYS, and every relay
// already holds the public key it checks tokens against. A relay check-in would have needed
// a control-plane address, an identity and a credential on every relay, which is three new
// settings for the deployment that has one relay and wanted none.
//
// Two things here, kept apart because they are read by different people. Ask and the Prober
// put what a relay said into PostgreSQL, where every replica can see it. Judge reads it back
// and decides what it means, against the reader's clock, in the one place the threshold
// lives — so the API, a page and whatever the commercial layer builds on that API cannot each
// decide for themselves how long a silence has to last.
package relayhealth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/meshpnet/meshp/internal/clock"
	"github.com/meshpnet/meshp/internal/logx"
	"github.com/meshpnet/meshp/internal/relayproto"
	"github.com/meshpnet/meshp/internal/relaytoken"
	"github.com/meshpnet/meshp/internal/store"
)

const (
	// Interval is how often each replica asks each relay.
	//
	// Often enough that "drained" appears within seconds of being true, rare enough that a
	// deployment's relays see one small datagram per replica every few seconds and the
	// database one row update — which is what keeps this out of ADR-0012's argument about
	// liveness and write rates, an argument about devices rather than about relays.
	Interval = 15 * time.Second

	// SilentAfter is how long since a relay last answered before it is no longer up.
	//
	// Three intervals, so one lost datagram — or two — does not make a relay flap. With
	// several replicas each asking, a relay is answered far more often than this, and the
	// bound is about the relay rather than about which replica asked.
	SilentAfter = 3 * Interval

	// AnswerTimeout is how long one endpoint gets to answer before the next is tried. The
	// agent's own figure for a hello (relayclient.DefaultHelloTimeout), for the same reason:
	// the common failure is a filtered port that will never answer.
	AnswerTimeout = 2 * time.Second

	// tokenTTL is how long the credential a question carries stays good.
	//
	// It is minted for each round and used within seconds, so the life it needs is set by
	// something else: the relay checks the expiry against its own clock, and a relay a minute
	// or two ahead of the control plane would refuse a credential that short while still
	// accepting every agent's half-hour one — reading as a misconfigured key when it is a
	// clock. Five minutes absorbs ordinary drift, and what it costs is small: the whole value
	// of a copied one is asking a relay the same question until it expires.
	tokenTTL = 5 * time.Minute
)

// Errors Ask distinguishes, because they mean different things to an operator.
var (
	// ErrNoAnswer means no endpoint answered: the relay is down, unreachable from this
	// replica, or older than the question and dropping it unread.
	ErrNoAnswer = errors.New("relayhealth: no endpoint answered")

	// ErrRefused means the relay answered and declined. Almost always a relay configured
	// with a public key that is not this deployment's — a relay that refuses the control
	// plane refuses every agent too, so this is louder than silence, not quieter.
	ErrRefused = errors.New("relayhealth: the relay refused this control plane's credential")
)

// Request is what one question carries.
type Request struct {
	// Key is the key the token names. Not a WireGuard key: the relay checks only that the
	// frame and the token agree, so it is generated per prober and means nothing else.
	Key relayproto.Key

	// Token is a relaytoken for relaytoken.Deployment, signed by this deployment.
	Token []byte

	// Timeout bounds each endpoint. Zero means AnswerTimeout.
	Timeout time.Duration
}

// NewRequest signs a question this deployment's relays will answer, good until expires.
func NewRequest(signer ed25519.PrivateKey, key relayproto.Key, expires time.Time) (Request, error) {
	token, err := relaytoken.Issue(signer, key, relaytoken.Deployment, expires)
	if err != nil {
		return Request{}, err
	}
	return Request{Key: key, Token: token}, nil
}

// Ask asks one relay how it is, trying its endpoints in order until one answers.
//
// In order, as an agent does, and stopping at the first answer: the endpoints are one relay
// listening on several ports, so any of them answers for the whole process. A refusal is
// remembered and the rest are still tried, for the reason relayclient gives — a refusal is
// about the credential rather than the path, and it costs little to be sure.
func Ask(ctx context.Context, endpoints []string, req Request) (relayproto.Status, error) {
	if len(endpoints) == 0 {
		return relayproto.Status{}, fmt.Errorf("%w: it has no endpoints", ErrNoAnswer)
	}
	if req.Timeout <= 0 {
		req.Timeout = AnswerTimeout
	}

	var refused bool
	var last error
	for _, endpoint := range endpoints {
		if err := ctx.Err(); err != nil {
			return relayproto.Status{}, err
		}
		status, err := askOne(ctx, endpoint, req)
		if err == nil {
			return status, nil
		}
		if errors.Is(err, ErrRefused) {
			refused = true
		}
		last = err
	}
	if refused {
		return relayproto.Status{}, ErrRefused
	}
	return relayproto.Status{}, fmt.Errorf("%w: tried %d, last: %w", ErrNoAnswer, len(endpoints), last)
}

// askOne puts the question to one endpoint.
//
// A connected socket, so the kernel discards anything that does not come from the address
// asked — and a reply must also echo this question's nonce, which is what stops a sender who
// is not on the path from answering for the relay. Anything else that arrives is skipped
// rather than treated as an answer.
func askOne(ctx context.Context, endpoint string, req Request) (relayproto.Status, error) {
	var nonce [relayproto.NonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return relayproto.Status{}, fmt.Errorf("relayhealth: a nonce: %w", err)
	}

	dialCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "udp", endpoint)
	if err != nil {
		return relayproto.Status{}, fmt.Errorf("%w: %s: %w", ErrNoAnswer, endpoint, err)
	}
	defer func() { _ = conn.Close() }()

	frame := relayproto.Frame{
		Type:    relayproto.TypeStatus,
		Key:     req.Key,
		Payload: relayproto.StatusRequest{Nonce: nonce, Token: req.Token}.Encode(),
	}
	out := make([]byte, relayproto.HeaderLen+len(frame.Payload))
	n, err := frame.Encode(out)
	if err != nil {
		return relayproto.Status{}, err
	}
	if _, err := conn.Write(out[:n]); err != nil {
		return relayproto.Status{}, fmt.Errorf("%w: %s: %w", ErrNoAnswer, endpoint, err)
	}

	deadline, _ := dialCtx.Deadline()
	if err := conn.SetReadDeadline(deadline); err != nil {
		return relayproto.Status{}, err
	}
	in := make([]byte, relayproto.HeaderLen+relayproto.MaxPayload)
	for {
		n, err := conn.Read(in)
		if err != nil {
			// A timeout, or the port answering with ICMP unreachable — which a connected
			// socket reports as a read error. Either way nobody answered the question.
			return relayproto.Status{}, fmt.Errorf("%w: %s: %w", ErrNoAnswer, endpoint, err)
		}
		reply, err := relayproto.Decode(in[:n])
		if err != nil {
			continue
		}
		switch reply.Type {
		case relayproto.TypeStatusReply:
			status, err := relayproto.ParseStatus(reply.Payload)
			if err != nil || status.Nonce != nonce {
				continue
			}
			return status, nil
		case relayproto.TypeRefused:
			return relayproto.Status{}, fmt.Errorf("%w (%s)", ErrRefused, endpoint)
		}
	}
}

// Recorder is where a Prober reads relays from and writes what they said. *store.Store is
// one; an interface so the loop can be tested without a database.
type Recorder interface {
	ListRelays(ctx context.Context) ([]store.Relay, error)
	RecordRelaySeen(ctx context.Context, slug string, seenAt time.Time, sessions int) (bool, error)
}

// Config configures a Prober.
type Config struct {
	Store  Recorder
	Signer ed25519.PrivateKey
	Clock  clock.Clock
	Log    *slog.Logger

	// Interval between rounds; zero means Interval. Timeout per endpoint; zero means
	// AnswerTimeout. Both exist so a test need not wait for real ones.
	Interval time.Duration
	Timeout  time.Duration
}

// Prober asks every relay, every Interval, and writes down what each said.
//
// Every replica runs one. Nothing coordinates them, deliberately: the writes only ever move
// a relay's record forward, so two replicas asking the same relay agree by construction, and
// a relay that one replica cannot reach is still up for an operator reading any of them —
// "up" means some replica heard from it, which is the most this control plane can know.
type Prober struct {
	store    Recorder
	signer   ed25519.PrivateKey
	key      relayproto.Key
	clk      clock.Clock
	log      *slog.Logger
	interval time.Duration
	timeout  time.Duration

	// outcomes is what each relay last did, for this replica's log only: a line when that
	// changes rather than one per relay per round.
	mu       sync.Mutex
	outcomes map[string]string
}

// NewProber returns a Prober, which does nothing until Run.
func NewProber(cfg Config) (*Prober, error) {
	if cfg.Store == nil {
		return nil, errors.New("relayhealth: a store is required")
	}
	if len(cfg.Signer) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("relayhealth: signing key is %d bytes, want %d; "+
			"a control plane that cannot sign cannot ask", len(cfg.Signer), ed25519.PrivateKeySize)
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = Interval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = AnswerTimeout
	}

	// Random per prober: the relay checks only that a frame and its token name the same key,
	// and a key that meant something elsewhere would be a key that could be confused with it.
	var key relayproto.Key
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("relayhealth: a key: %w", err)
	}
	return &Prober{
		store: cfg.Store, signer: cfg.Signer, key: key, clk: cfg.Clock, log: cfg.Log,
		interval: cfg.Interval, timeout: cfg.Timeout, outcomes: map[string]string{},
	}, nil
}

// Run asks every relay now and every interval after, until ctx ends.
func (p *Prober) Run(ctx context.Context) {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		p.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Round asks every relay once, concurrently, and records each answer as it arrives.
//
// Relays are read from the registry rather than from configuration, so a relay is asked
// about at the endpoints every replica agrees it has. Draining and disabled relays are asked
// too: whether they still hold sessions is the question a drain is waiting on.
func (p *Prober) Round(ctx context.Context) {
	relays, err := p.store.ListRelays(ctx)
	if err != nil {
		if ctx.Err() == nil {
			p.log.Warn("could not read the relays to check on them", "error", err,
				"consequence", "relay health stops advancing until the next round")
		}
		return
	}
	if len(relays) == 0 {
		return
	}

	req, err := NewRequest(p.signer, p.key, p.clk.Now().Add(tokenTTL))
	if err != nil {
		p.log.Error("could not sign a relay status request", "error", err)
		return
	}
	req.Timeout = p.timeout

	var wg sync.WaitGroup
	for _, relay := range relays {
		wg.Add(1)
		go func(relay store.Relay) {
			defer wg.Done()
			p.check(ctx, relay, req)
		}(relay)
	}
	wg.Wait()
}

// check asks one relay and records the answer.
func (p *Prober) check(ctx context.Context, relay store.Relay, req Request) {
	status, err := Ask(ctx, relay.Endpoints, req)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		// Nothing is written. Silence is the absence of a newer answer, and a relay goes
		// from up to silent by time passing rather than by any one replica deciding so —
		// otherwise a replica that cannot reach a relay would overrule one that can.
		if errors.Is(err, ErrRefused) {
			p.note(relay.Slug, "refused", func() {
				p.log.Error("a relay refused this control plane's status request",
					"relay", relay.Slug,
					"consequence", "if it is refusing the signature it will refuse every agent's token too",
					"hint", "its MESHP_RELAY_ISSUER_KEY must be the public half of this control plane's "+
						"MESHP_RELAY_SIGNING_KEY; the relay's own log says what it objected to")
			})
			return
		}
		p.note(relay.Slug, "silent", func() {
			p.log.Warn("a relay did not answer a status request",
				"relay", relay.Slug, "error", logx.SafeError(err),
				"note", "it is down, unreachable from this replica, or older than this control plane")
		})
		return
	}

	seenAt := p.clk.Now()
	if _, err := p.store.RecordRelaySeen(ctx, relay.Slug, seenAt, int(status.Sessions)); err != nil {
		if ctx.Err() == nil {
			p.log.Warn("could not record a relay's answer", "relay", relay.Slug, "error", err)
		}
		return
	}
	p.note(relay.Slug, "up", func() {
		p.log.Info("a relay is answering status requests",
			"relay", relay.Slug, "sessions", status.Sessions)
	})
}

// note runs say when a relay's outcome differs from the last one this replica saw.
func (p *Prober) note(slug, outcome string, say func()) {
	p.mu.Lock()
	changed := p.outcomes[slug] != outcome
	p.outcomes[slug] = outcome
	p.mu.Unlock()
	if changed {
		say()
	}
}
