package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/meshpnet/meshp/internal/challenge"
	"github.com/meshpnet/meshp/internal/clock"
	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/store"
	dbgen "github.com/meshpnet/meshp/internal/store/gen"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// ChallengePurpose separates session challenges from every other use of the
// deployment secret. An enrolment challenge must not open a session: a device whose
// membership has been revoked could otherwise present a leftover enrolment challenge
// and be let back in.
const ChallengePurpose = "meshp session challenge v1"

const (
	// helloDeadline is how long a connection may stay open without identifying
	// itself. An unauthenticated socket holding a goroutine and a database-free slot
	// is cheap, but not free, and there is no reason for a real agent to be slow here.
	helloDeadline = 10 * time.Second

	// writeTimeout bounds a single write. Without it, a peer that stops reading holds
	// the writer goroutine indefinitely.
	writeTimeout = 10 * time.Second

	// readIdleTimeout is how long the server waits for the agent to send anything at all.
	//
	// A backstop now, not the bound. It is reset by every message the agent writes, so the
	// agent decides when it moves — and a closed laptop's session stayed open under it for
	// nearly ten minutes, which only the agent writing could have done (liveness.go). Whether
	// a device is connected is decided by probeLiveness, on this process's clock; this is what
	// still ends a session whose agent answers pings but has stopped writing, which a healthy
	// one never does: it heartbeats every twenty-five seconds.
	readIdleTimeout = 90 * time.Second

	// maxMessageBytes caps one protocol message. A snapshot for a large network is
	// the biggest thing that crosses this channel, and it travels the other way.
	maxMessageBytes = 1 << 20
)

// Config wires a Server.
type Config struct {
	// MasterSecret derives the session challenge key.
	MasterSecret []byte

	// Relays is what this deployment offers, sent to agents as part of desired state.
	Relays *meshpv1.RelayConfig

	// AnnounceControlURL is an address this control plane tells every agent it can now be
	// reached at, or empty to announce nothing (ADR-0034). Already validated: a typo here
	// should fail where it was written, not on every device that receives it.
	AnnounceControlURL string

	// RelayIssuer mints relay credentials when asked. Nil where a deployment has not
	// configured relaying: enrolment and state still work, and an agent asking for a token
	// is told relaying is unavailable rather than met with silence (ADR-0017).
	RelayIssuer *RelayIssuer

	// LivenessInterval and LivenessTimeout replace how often an agent is asked to prove it is
	// running and how long it has to answer. Zero means the defaults, which are what a
	// deployment should run: they are what LivenessBound and the documentation state. They
	// exist so a test can hold a session to the bound in milliseconds rather than a minute.
	//
	// Real durations, not Clock readings. The probe is enforced by the websocket library's
	// own deadlines, which a fake clock does not reach.
	LivenessInterval time.Duration
	LivenessTimeout  time.Duration

	Clock clock.Clock
	Log   *slog.Logger
}

// Server terminates control-channel sessions.
type Server struct {
	store      *store.Store
	hub        *Hub
	builder    *StateBuilder
	challenger *challenge.Challenger
	relay      *RelayIssuer
	clk        clock.Clock
	log        *slog.Logger

	livenessInterval time.Duration
	livenessTimeout  time.Duration
}

// NewServer builds a Server.
func NewServer(st *store.Store, hub *Hub, cfg Config) (*Server, error) {
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.LivenessInterval <= 0 {
		cfg.LivenessInterval = livenessInterval
	}
	if cfg.LivenessTimeout <= 0 {
		cfg.LivenessTimeout = livenessTimeout
	}
	challenger, err := challenge.New(cfg.MasterSecret, ChallengePurpose, challenge.DefaultTTL, cfg.Clock)
	if err != nil {
		return nil, err
	}
	builder := NewStateBuilder(st).
		WithRelays(cfg.Relays).
		WithLogger(cfg.Log).
		WithControlPlane(cfg.AnnounceControlURL)
	return &Server{
		store:            st,
		hub:              hub,
		builder:          builder,
		challenger:       challenger,
		relay:            cfg.RelayIssuer,
		clk:              cfg.Clock,
		log:              cfg.Log,
		livenessInterval: cfg.LivenessInterval,
		livenessTimeout:  cfg.LivenessTimeout,
	}, nil
}

// Hub exposes the registry so mutations elsewhere can notify connected agents.
func (s *Server) Hub() *Hub { return s.hub }

// IssueChallenge mints a challenge for a membership to sign.
//
// Bound to both the identity key and the membership, so a challenge obtained for one
// cannot be spent on the other. It deliberately does not check that the membership
// exists: doing so would make this an enumeration oracle for membership ids, and the
// signature check at connect time is what actually decides.
func (s *Server) IssueChallenge(identityPublicKey []byte, membershipID uuid.UUID) (challenge.Challenge, error) {
	if len(identityPublicKey) == 0 {
		return challenge.Challenge{}, errors.New("session: an identity public key is required")
	}
	id := membershipID
	return s.challenger.Issue(identityPublicKey, id[:])
}

// Serve upgrades an HTTP request to a control-channel session and runs it until the
// agent goes away or the context ends.
func (s *Server) Serve(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// No compression: the payload is protobuf, which compresses poorly, and
		// compressing attacker-influenced data alongside server data is a class of
		// problem worth not having.
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		// Accept has already answered the request.
		s.log.Debug("control channel upgrade failed", "error", err)
		return
	}
	conn.SetReadLimit(maxMessageBytes)

	// Detached from the request context on purpose. A session outlives the HTTP
	// handler's notion of a request, and cancelling on request completion would tear
	// down every connection the moment it was established.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()

	sess, err := s.handshake(ctx, conn)
	if err != nil {
		s.log.Info("control channel rejected", "error", err, "remote", r.RemoteAddr)
		// The reason goes to the client as a close code and to us as a log line. It is
		// deliberately terse on the wire: an agent needs to know it failed, not which
		// check failed.
		_ = conn.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}

	s.run(ctx, conn, sess)
}

// handshake reads and verifies ClientHello, then registers the session.
func (s *Server) handshake(ctx context.Context, conn *websocket.Conn) (*Session, error) {
	helloCtx, cancel := context.WithTimeout(ctx, helloDeadline)
	defer cancel()

	msg, err := readClientMessage(helloCtx, conn)
	if err != nil {
		return nil, fmt.Errorf("reading hello: %w", err)
	}
	hello := msg.GetHello()
	if hello == nil {
		return nil, errors.New("first message was not a hello")
	}

	membershipID, err := uuid.Parse(hello.GetMembershipId())
	if err != nil {
		return nil, fmt.Errorf("membership id: %w", err)
	}

	// Order matters. The challenge is checked before anything touches the database, so
	// an unauthenticated caller cannot make the control plane do queries.
	id := membershipID
	if err := s.challenger.Verify(hello.GetChallenge(), hello.GetIdentityPublicKey(), id[:]); err != nil {
		return nil, fmt.Errorf("challenge: %w", err)
	}
	if err := keys.VerifyIdentity(hello.GetIdentityPublicKey(), hello.GetChallenge(), hello.GetChallengeSignature()); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}

	membership, err := s.store.Queries().GetMembershipForSession(ctx, membershipID)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, errors.New("no such membership")
		}
		return nil, fmt.Errorf("loading membership: %w", err)
	}

	// The signature proves possession of *a* key; this proves it is the key recorded
	// for this membership's device. Without it, any enrolled device could request a
	// challenge for any membership id and open somebody else's session.
	if !constantTimeEqualBytes(membership.IdentityPublicKey, hello.GetIdentityPublicKey()) {
		return nil, errors.New("identity key does not belong to that membership")
	}
	if membership.DeviceRevokedAt != nil {
		return nil, errors.New("device has been revoked")
	}
	if membership.MembershipState != "active" {
		return nil, fmt.Errorf("membership is %s", membership.MembershipState)
	}

	sess := newSession(uuid.NewString(), membershipID, membership.NetworkID, membership.DeviceID, s.clk.Now())
	sess.setApplied(int64(hello.GetAppliedStateVersion()))

	if displaced := s.hub.Add(sess); displaced != nil {
		// The device reconnected without the old connection having been noticed as
		// dead. The newcomer wins.
		s.log.Info("replacing an existing session",
			"membership_id", membershipID, "old_session", displaced.ID, "new_session", sess.ID)
		displaced.Close()
	}

	if _, err := s.store.Queries().RecordSessionConnected(ctx, dbgen.RecordSessionConnectedParams{
		MembershipID: membershipID,
		Now:          ptrTime(s.clk.Now()),
		LeaseMs:      s.leaseFor().Milliseconds(),
		SessionID:    ptrString(sess.ID),
	}); err != nil {
		// Not fatal. The session works without the bookkeeping, and refusing to serve a
		// device because a presence row could not be written would turn a cosmetic
		// failure into an outage.
		s.log.Warn("could not record session as connected", "membership_id", membershipID, "error", err)
	}

	// What the device says it can do, as of now. Every hello carries it and nothing kept it
	// until ADR-0033, so a device enrolled by an older agent — which sent no capabilities at
	// enrolment — was a device the control plane knew nothing about, however often it said.
	// It is also how a change reaches the overview: an upgrade that brings a packet filter,
	// or a host that lost the one it had.
	//
	// Not fatal, for RecordSessionConnected's reason. Absent from a hello is left alone
	// rather than written as "nothing", which would erase what the device said last.
	if caps := hello.GetCapabilities(); caps != nil {
		if encoded, err := store.EncodeCapabilities(caps); err != nil {
			s.log.Warn("could not encode what this device can do", "membership_id", membershipID, "error", err)
		} else if _, err := s.store.Queries().UpdateDeviceCapabilities(ctx, dbgen.UpdateDeviceCapabilitiesParams{
			ID:           membership.DeviceID,
			Capabilities: encoded,
		}); err != nil {
			s.log.Warn("could not record what this device can do", "membership_id", membershipID, "error", err)
		}
	}

	s.log.Info("control channel established",
		"session", sess.ID,
		"membership_id", membershipID,
		"device", membership.DeviceName,
		"agent_version", hello.GetAgentVersion(),
		"applied_version", hello.GetAppliedStateVersion())

	return sess, nil
}

// run serves a session until it ends.
func (s *Server) run(ctx context.Context, conn *websocket.Conn, sess *Session) {
	defer func() {
		s.hub.Remove(sess)
		sess.Close()

		// A short, independent context: the session's is already cancelled by the time
		// this runs, and the bookkeeping is still worth attempting.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.store.Queries().RecordSessionDisconnected(cleanupCtx, dbgen.RecordSessionDisconnectedParams{
			MembershipID: sess.MembershipID,
			SessionID:    ptrString(sess.ID),
		}); err != nil {
			s.log.Debug("could not clear session presence", "session", sess.ID, "error", err)
		}
		s.log.Info("control channel closed",
			"session", sess.ID, "membership_id", sess.MembershipID, "overran", sess.Overran())
	}()

	// ServerHello, then the first snapshot.
	membership, err := s.store.Queries().GetMembershipForSession(ctx, sess.MembershipID)
	if err != nil {
		s.log.Error("could not load membership after handshake", "session", sess.ID, "error", err)
		_ = conn.Close(websocket.StatusInternalError, "internal error")
		return
	}

	hello := &meshpv1.ServerMessage{
		Payload: &meshpv1.ServerMessage_Hello{Hello: &meshpv1.ServerHello{
			SessionId:           sess.ID,
			MembershipId:        sess.MembershipID.String(),
			NetworkId:           sess.NetworkID.String(),
			Addresses:           addressesOf(membership.AddressV4, membership.AddressV6),
			CurrentStateVersion: uint64(membership.StateVersion),
			SnapshotFollows:     true,
		}},
	}
	// Written here, before anything else can write, rather than queued (#252). Queued, it sat
	// in sess.send beside the nudge for the snapshot, and the loop below selects over both: Go
	// picks between ready cases at random, so the snapshot went first about half the time. This
	// goroutine is the only one that writes messages, and nothing else is running yet that
	// could — the read loop and the prober start below — so this is first by construction
	// rather than by luck. A failed write is a session that never started.
	if err := writeServerMessage(ctx, conn, hello); err != nil {
		s.log.Debug("could not send the server hello", "session", sess.ID, "error", err)
		return
	}
	sess.Notify() // the snapshot itself, which the loop sends

	readErr := make(chan error, 1)
	go func() { readErr <- s.readLoop(ctx, conn, sess) }()

	// Buffered so the prober never blocks on a session that has already ended.
	unanswered := make(chan error, 1)
	go s.probeLiveness(ctx, conn, sess, unanswered)

	for {
		select {
		case <-ctx.Done():
			_ = conn.Close(websocket.StatusGoingAway, "shutting down")
			return

		case <-sess.Closed():
			_ = conn.Close(websocket.StatusNormalClosure, "session replaced or ended")
			return

		case err := <-readErr:
			if err != nil && !isExpectedClose(err) {
				s.log.Info("control channel read ended", "session", sess.ID, "error", err)
			}
			return

		case err := <-unanswered:
			s.log.Info("control channel ended: the agent stopped answering",
				"session", sess.ID, "membership_id", sess.MembershipID,
				"error", err, "waited", s.livenessTimeout)
			// No closing handshake. An agent that has not answered a ping in this long will
			// not answer a close frame either, and Close would wait for one — holding the
			// device's presence, which is cleared on the way out, for seconds more than the
			// bound allows.
			_ = conn.CloseNow()
			return

		case msg := <-sess.send:
			if err := writeServerMessage(ctx, conn, msg); err != nil {
				s.log.Debug("control channel write failed", "session", sess.ID, "error", err)
				return
			}

		case msg := <-sess.farewell:
			// Written and then closed, in that order, which is the reason this is its own
			// case rather than an enqueue followed by a Close: those are two ready cases in
			// one select, and the agent would be cut off before hearing why about half the
			// time.
			if err := writeServerMessage(ctx, conn, msg); err != nil {
				s.log.Debug("could not deliver a farewell", "session", sess.ID, "error", err)
			}
			_ = conn.Close(websocket.StatusNormalClosure, "revoked")
			sess.Close()
			return

		case <-sess.notify:
			if err := s.pushState(ctx, conn, sess); err != nil {
				s.log.Info("could not push state", "session", sess.ID, "error", err)
				return
			}
		}
	}
}

// pushState sends whatever the agent needs to reach the current version.
//
// Relative to what the agent last acknowledged, so a device that is current gets an empty
// delta and a device that is behind gets only the difference. The builder decides between
// a delta and a snapshot; this only has to ask from the right place.
func (s *Server) pushState(ctx context.Context, conn *websocket.Conn, sess *Session) error {
	delta, err := s.builder.For(ctx, sess.MembershipID, uint64(sess.AppliedVersion()))
	if err != nil {
		return err
	}
	return writeServerMessage(ctx, conn, &meshpv1.ServerMessage{
		Payload: &meshpv1.ServerMessage_StateDelta{StateDelta: delta},
	})
}

// readLoop consumes agent messages until the connection ends.
func (s *Server) readLoop(ctx context.Context, conn *websocket.Conn, sess *Session) error {
	for {
		readCtx, cancel := context.WithTimeout(ctx, readIdleTimeout)
		msg, err := readClientMessage(readCtx, conn)
		cancel()
		if err != nil {
			return err
		}

		switch payload := msg.Payload.(type) {
		case *meshpv1.ClientMessage_StateAck:
			s.handleAck(ctx, sess, payload.StateAck)

		case *meshpv1.ClientMessage_ReachabilityReport:
			s.handleReachabilityReport(ctx, sess, payload.ReachabilityReport)

		case *meshpv1.ClientMessage_RelayTokenRequest:
			s.handleRelayTokenRequest(ctx, sess)

		case *meshpv1.ClientMessage_Heartbeat:
			s.handleHeartbeat(ctx, sess, payload.Heartbeat)

		case *meshpv1.ClientMessage_PathReport:
			s.handlePathReport(sess, payload.PathReport)

		case *meshpv1.ClientMessage_Hello:
			// One hello per connection. A second is either a confused agent or somebody
			// trying to change identity mid-session.
			return errors.New("received a second hello on an established session")

		default:
			// Signalling arrives here once the subsystem that consumes it exists.
			// Ignoring an unknown payload rather than closing is deliberate: a newer agent
			// must be able to send something this server has never heard of (ADR-0008).
			s.log.Debug("ignoring an unhandled client message",
				"session", sess.ID, "type", fmt.Sprintf("%T", msg.Payload))
		}
	}
}

// handleAck records that an agent applied a version.
func (s *Server) handleAck(ctx context.Context, sess *Session, ack *meshpv1.StateAck) {
	applied := int64(ack.GetAppliedVersion())
	previous := sess.AppliedVersion()

	if ack.GetError() != "" {
		s.log.Warn("agent could not fully apply state",
			"session", sess.ID, "version", applied,
			"error", ack.GetError(), "unapplied", ack.GetUnappliedComponents())
	}

	// Only a change is worth a write. A fleet acknowledging the same version every
	// thirty seconds would otherwise be a steady stream of no-op updates against the
	// rows that hold desired state (ADR-0012).
	if applied == previous && ack.GetError() == "" {
		return
	}
	sess.setApplied(applied)

	if _, err := s.store.Queries().RecordAppliedVersion(ctx, dbgen.RecordAppliedVersionParams{
		MembershipID:   sess.MembershipID,
		AppliedVersion: applied,
		Now:            ptrTime(s.clk.Now()),
		LastError:      ack.GetError(),
		// A nil Go slice becomes SQL NULL rather than an empty array, and the column is
		// NOT NULL — so an agent reporting nothing unapplied, which is the common case,
		// would fail the write.
		UnappliedComponents: nonNilStrings(ack.GetUnappliedComponents()),
	}); err != nil {
		s.log.Warn("could not record applied version", "session", sess.ID, "error", err)
	}
}

// handleHeartbeat answers a liveness check and tells the agent whether it is behind.
func (s *Server) handleHeartbeat(ctx context.Context, sess *Session, hb *meshpv1.Heartbeat) {
	membership, err := s.store.Queries().GetMembershipForSession(ctx, sess.MembershipID)
	if err != nil {
		s.log.Debug("heartbeat could not read state version", "session", sess.ID, "error", err)
		return
	}
	current := uint64(membership.StateVersion)

	// The safety net for a push that never arrived: if the agent is behind, it learns
	// so from the acknowledgement rather than waiting for a notification that was
	// already lost (ADR-0012 requires that a missed notify degrade to latency, not to
	// a permanently stale agent).
	behind := hb.GetAppliedStateVersion() < current
	sess.enqueue(&meshpv1.ServerMessage{
		Payload: &meshpv1.ServerMessage_HeartbeatAck{HeartbeatAck: &meshpv1.HeartbeatAck{
			CurrentStateVersion: current,
			ServerTimeUnixMs:    s.clk.Now().UnixMilli(),
			StateAvailable:      behind,
		}},
	})
	if behind {
		sess.Notify()
	}
}

// --- wire helpers -----------------------------------------------------------

func readClientMessage(ctx context.Context, conn *websocket.Conn) (*meshpv1.ClientMessage, error) {
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, fmt.Errorf("expected a binary frame, got %v", typ)
	}
	var msg meshpv1.ClientMessage
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("malformed message: %w", err)
	}
	return &msg, nil
}

func writeServerMessage(ctx context.Context, conn *websocket.Conn, msg *meshpv1.ServerMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encoding message: %w", err)
	}
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return conn.Write(writeCtx, websocket.MessageBinary, data)
}

// isExpectedClose reports whether an error is a connection ending normally rather
// than something worth logging at info level.
func isExpectedClose(err error) bool {
	if errors.Is(err, context.Canceled) {
		return true
	}
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return true
	}
	return false
}

func ptrTime(t time.Time) *time.Time { return &t }

// nonNilStrings turns a nil slice into an empty one.
//
// PostgreSQL text[] columns declared NOT NULL reject a nil Go slice, because pgx sends
// it as NULL rather than as '{}'. The distinction does not exist in Go, which is why
// this keeps catching people.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func ptrString(s string) *string { return &s }

// constantTimeEqualBytes compares two byte slices without leaking their contents
// through timing. The keys here are public, so this is caution rather than necessity —
// but a comparison that becomes security-relevant later should already be correct.
func constantTimeEqualBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
