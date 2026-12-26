// Package sessionclient is the device half of the control channel.
//
// It holds one connection per network membership, receives desired state, hands it to
// an Applier and acknowledges the version that was applied (Invariant 14).
//
// Losing the control plane must not disturb networking that is already up
// (Invariant 15). Nothing here tears anything down on disconnect: it reconnects, and
// the Applier is only ever asked to move toward a new state, never to abandon the
// current one.
package sessionclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/meshpnet/meshp/internal/controlurl"
	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/logx"
	"github.com/meshpnet/meshp/internal/peerset"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// heartbeatInterval is well inside the server's idle timeout, so a healthy connection is
// never mistaken for a dead one.
//
// A variable so a test can shorten it. The heartbeat is not only a liveness tick — it is the
// only thing that carries a reachability report on a network quiet enough to send no state
// deltas, which is exactly the network where a device failing over has news worth hearing.
// Leaving that call site untestable is how it comes to be missing.
var heartbeatInterval = 25 * time.Second

const (
	dialTimeout     = 20 * time.Second
	writeTimeout    = 10 * time.Second
	readIdleTimeout = 90 * time.Second
	maxMessageBytes = 1 << 20

	minBackoff = 500 * time.Millisecond
	maxBackoff = 30 * time.Second
)

// helloTimeout bounds how long Verify waits for the control plane to accept this device. The
// server gives a connection ten seconds to identify itself, so an answer that has not come in
// fifteen is not coming.
const helloTimeout = 15 * time.Second

// maxBeforeWelcome is how many other messages Verify will pass over while waiting for the
// welcome. A real control plane sends at most one — the first state — ahead of it.
const maxBeforeWelcome = 8

// ErrRevoked means the control plane ended this membership. Terminal: reconnecting would
// be refused, and retrying forever would hide the reason behind a backoff loop.
var ErrRevoked = errors.New("sessionclient: this device has been revoked from the network")

// ErrRefused means a control plane answered and would not open a session for this device.
//
// Separate from failing to reach one, because the two send somebody to different places: an
// address that does not answer is a network or DNS problem, and one that answers and refuses
// is a control plane that does not know this device — a different deployment, a typo that
// happens to resolve, or a membership that has since been revoked.
var ErrRefused = errors.New("sessionclient: the control plane there would not open a session for this device")

// Applier converges the device toward a desired state.
//
// It is handed the complete desired state, not the delta that produced it. Folding deltas
// is this package's job, and the difference matters: an Applier given a target is
// idempotent by construction and can be run twice with the same result (Invariant 18),
// while an Applier given an instruction has to remember what it did last time and is
// wrong in a way nothing detects if it ever forgets.
//
// It also means the reconciler compares desired state against what the host actually has,
// rather than against what it believes it applied — which is the only version of that
// comparison that survives somebody editing a WireGuard interface by hand.
//
// It returns the components it could not apply rather than only an error, so a partial
// failure is reported honestly: the control plane can show "this device has DNS but not
// routes" instead of deciding the whole thing either worked or did not.
type Applier interface {
	Apply(ctx context.Context, state *peerset.Set) (unapplied []string, err error)
}

// PathReports is asked what the tunnel currently looks like.
//
// Separate from Applier on purpose. Applying is a thing the agent is told to do; this is a
// thing it is asked about, and the two run on different clocks — the whole point is to hear
// from a device between reconciles, when nothing has changed and the tunnel has quietly
// stopped working anyway.
//
// Returning nil means "nothing to say", which is not the same as a report with no paths: a
// membership whose interface has not come up has no data plane to describe, and sending an
// empty report would tell the control plane its peers are all down.
type PathReports interface {
	Paths() *meshpv1.PathReport
}

// RelayCredentials is whatever needs a relay token, if anything does.
//
// The agent asks and the server answers; the server never pushes (ADR-0017). This is the
// asking half, kept behind an interface so the control channel carries the credential
// without owning a relay connection — a session dropping must not take relayed paths with
// it (Invariant 15), which it would if the client held the relay itself.
type RelayCredentials interface {
	// NeedsToken reports whether to ask now. Called on every heartbeat, so it is also
	// where a refusal is throttled: an implementation that kept saying yes after being
	// declined would turn one misconfigured deployment into a request loop.
	NeedsToken() bool

	// SetToken hands over an issued credential.
	SetToken(token []byte, expiresAt time.Time)

	// TokenRefused reports that the server declined, and why.
	TokenRefused(reason string)
}

// Revoker is told that this membership is over.
//
// The control plane says so as a courtesy, not as the mechanism: by the time this arrives
// the other devices have already been told to drop this one's key, so the membership is
// finished whether or not the message is received or acted on. What acting on it buys is
// tidiness — an interface torn down rather than left up and carrying nothing — and a
// person at the keyboard being told why.
type Revoker interface {
	Revoked(reason string, wipeLocalState bool)
}

// ReachabilityReports supplies this device's verdicts on the advertisers it is routing
// through.
//
// The control plane cannot learn this by asking. It can reach an advertiser's host and still
// know nothing about whether traffic sent through it arrives, so the devices behind it are
// the only source — and their reports are what reorder the candidates every other device is
// handed. A device that decided locally and never said so would keep the next device being
// sent to the same dead gateway.
//
// Behind an interface for the reason the relay credentials are: what produces these is the
// reconciler, on its own timer, and the session must be able to drop without the device
// forgetting what it has observed (Invariant 15).
type ReachabilityReports interface {
	// Pending takes the reports waiting to be sent. Taking, not copying: what comes back
	// is this client's to deliver.
	Pending() []*meshpv1.ReachabilityReport

	// Requeue hands back what could not be sent.
	Requeue(reports []*meshpv1.ReachabilityReport)
}

// Announcements is told when the control plane names an address for itself other than the
// one this client is using (ADR-0034).
//
// Told, and nothing more. Moving is the agent's decision: it owns the state file the address
// is persisted in, it has to verify the new address with an authenticated session before it
// trusts it, and it has to refuse an announcement that would take TLS away. A session client
// that moved itself on the strength of one message would be the thing the ADR is written
// against — a device that can be told where to get its configuration.
type Announcements interface {
	// ControlPlaneAnnounced is called from the read loop each time folded desired state
	// names an address that differs from the current one, so it must not block. The same
	// address arrives again with every delta while it stands; deciding how often to act on
	// it is the receiver's business.
	//
	// It is called once with an empty url when an address passed on earlier no longer
	// stands: withdrawn, or replaced by the one this client is already using. Whatever was
	// being done about it should stop.
	ControlPlaneAnnounced(url string)
}

// Options configures a Client.
type Options struct {
	ControlURL   string
	Identity     keys.Identity
	MembershipID uuid.UUID

	AgentVersion string
	OS           string
	OSVersion    string
	Hostname     string

	// Relay receives relay credentials as they are issued. Nil on a build or a platform
	// with no data plane, and the client then never asks for one — a token nothing can use
	// is a credential minted for no reason.
	Relay RelayCredentials

	// Revoked is told when the control plane ends this membership. Nil is fine: the
	// membership is over either way.
	Revoked Revoker

	// Reachability is asked for advertiser verdicts to send on. Nil on a build with no
	// data plane, which has nothing to observe and so nothing to say.
	Reachability ReachabilityReports

	// Paths is asked what this device's data plane looks like. Nil on a build with no
	// data plane, for the same reason.
	Paths PathReports

	// Announcements hears about an address the control plane announces for itself. Nil is
	// fine, and means announcements are ignored — which is what every agent built before
	// ADR-0034 does with them.
	Announcements Announcements

	// CanFilter is whether this host can enforce a packet filter.
	//
	// Reported honestly and never optimistically. The control plane refuses to place a
	// device that cannot enforce into a network whose policy limits what may reach it, and
	// reports one that is there anyway (ADR-0033), so a build that claimed more than it can
	// do would turn a refusal an operator can see into a network that quietly does not
	// enforce.
	CanFilter bool

	HTTPClient *http.Client
	Log        *slog.Logger
}

// Capabilities is what this build says it can do, given whether the host can filter.
//
// One function for the two places a device says it: the hello on every session, and the
// enrolment that places it in a network to begin with (ADR-0033). Two literals would be two
// claims, and the day they disagreed the control plane would decide a placement on one and
// report on the other.
func Capabilities(canFilter bool) *meshpv1.AgentCapabilities {
	return &meshpv1.AgentCapabilities{
		// Reported honestly: a control plane told otherwise would make decisions on the
		// strength of things this agent cannot do.
		Ipv6:               true,
		LocalFailover:      false,
		PacketFilter:       canFilter,
		SplitDns:           false,
		CanEgress:          false,
		CanAdvertiseRoutes: false,
	}
}

// Client maintains one control-channel session.
type Client struct {
	opts  Options
	log   *slog.Logger
	httpc *http.Client

	// mu guards state and the address. Three goroutines reach it: the read loop folds deltas
	// into it, the heartbeat reports its version, and whatever asks the daemon for status
	// reads both. Nothing here is contended — the lock is held for a map copy at most — but
	// without it the daemon's own status command races the session it is reporting on.
	mu sync.Mutex

	// controlURL is where this client connects, and urlErr why it cannot when it cannot.
	//
	// Not opts.ControlURL, which is what the client was built with: the address can change
	// under a running session (ADR-0034), and a field read by the reconnect loop and written
	// by whoever moved it needs the lock that opts does not have.
	controlURL string
	urlErr     error

	// drop ends the connection in progress, so a move takes effect now rather than whenever
	// the current session next fails. Nil between connections.
	drop context.CancelFunc

	// outstanding is the announced address last passed on and not yet withdrawn, so that its
	// withdrawal is passed on as well.
	outstanding string

	// moved wakes the reconnect loop after a move, so it reconnects at once rather than
	// sitting out a backoff that was earned by the old address.
	moved chan struct{}

	// state is the desired state as folded from everything received so far. It is the
	// only thing that licenses asking for a delta: a delta can be applied to it, and
	// there is nothing else to apply one to.
	state *peerset.Set

	// establishedAt is when the control plane last welcomed this client, zero when there
	// is no session right now.
	//
	// Tracked here because it is the only place that knows. The daemon supervises a
	// session for as long as a membership exists, so "the supervisor is running" is true
	// while every connection attempt is being refused — and status reporting that as
	// connected is the exact failure this project keeps guarding against: a device that
	// looks healthy and is not.
	establishedAt time.Time

	// clk is what notices this machine slept (wake.go). Replaced only by tests, and only
	// before the client runs.
	clk clocks
}

// New returns a Client.
func New(opts Options) *Client {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: dialTimeout}
	}
	c := &Client{
		opts: opts, log: opts.Log, httpc: opts.HTTPClient, state: peerset.New(),
		clk: systemClocks(), moved: make(chan struct{}, 1),
	}
	validated, err := controlurl.Validate(opts.ControlURL)
	if err != nil {
		c.urlErr = err
		return c
	}
	c.controlURL = validated
	return c
}

// ControlURL is where this client connects now.
func (c *Client) ControlURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.controlURL
}

// MoveTo makes this client connect somewhere else, starting now.
//
// It checks only that the address is one a control URL may be. Whether this device should
// trust it is decided before this is called (ADR-0034): the caller has completed an
// authenticated session there with Verify and persisted the answer, and this is the last
// step, not the decision.
//
// The connection in progress is dropped rather than left to fail on its own, and the
// reconnect skips its backoff. Desired state is kept, so the new session asks for a delta
// from what this device already holds rather than for the whole network again.
func (c *Client) MoveTo(raw string) error {
	validated, err := controlurl.Validate(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if validated == c.controlURL && c.urlErr == nil {
		c.mu.Unlock()
		return nil
	}
	c.controlURL, c.urlErr = validated, nil
	drop := c.drop
	c.mu.Unlock()

	select {
	case c.moved <- struct{}{}:
	default: // already signalled; one wake is enough
	}
	if drop != nil {
		drop()
	}
	return nil
}

// target is the address to connect to, or why there is none.
func (c *Client) target() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.controlURL, c.urlErr
}

// Connected reports whether a session is established right now, and since when.
func (c *Client) Connected() (bool, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.establishedAt.IsZero(), c.establishedAt
}

func (c *Client) setEstablished(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.establishedAt = at
}

// AppliedVersion is the newest version this client has applied.
func (c *Client) AppliedVersion() int64 { return int64(c.appliedVersion()) }

// PeerCount is how many peers the desired state currently holds.
func (c *Client) PeerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Len()
}

// appliedVersion is the version the client currently holds.
func (c *Client) appliedVersion() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Version()
}

// knowsARelay reports whether desired state names one.
func (c *Client) knowsARelay() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.state.Relays().GetRelays()) > 0
}

// maybeRequestRelayToken asks for a credential when there is somewhere to use one.
//
// Both conditions matter. Asking before desired state names a relay gets a refusal from a
// deployment that has simply not sent its relays yet, and asking on a build with no data
// plane mints a credential nothing will ever present.
//
// Non-blocking on a full queue: the writer is already behind, and a second request would
// not reach the server any sooner. The heartbeat asks again in 25 seconds.
func (c *Client) maybeRequestRelayToken(outbound chan<- *meshpv1.ClientMessage) {
	if c.opts.Relay == nil || !c.knowsARelay() || !c.opts.Relay.NeedsToken() {
		return
	}
	select {
	case outbound <- &meshpv1.ClientMessage{
		Payload: &meshpv1.ClientMessage_RelayTokenRequest{RelayTokenRequest: &meshpv1.RelayTokenRequest{}},
	}:
	default:
	}
}

// sendReachabilityReports passes on what this device has observed about its advertisers.
//
// Sent on the heartbeat and again as soon as state has been applied. The second matters more
// than it looks: applying state is what runs a reconcile, which is what produces a verdict,
// so waiting for the next tick would sit on the news for up to 25 seconds — and a device
// that has just failed over is exactly the device the control plane wants to hear from.
//
// A full queue stops the run and hands the rest back. The writer is already behind, and a
// report that waits is better than one that is lost: these are produced when something is
// already wrong.
func (c *Client) sendReachabilityReports(outbound chan<- *meshpv1.ClientMessage) {
	if c.opts.Reachability == nil {
		return
	}
	reports := c.opts.Reachability.Pending()
	for i, report := range reports {
		select {
		case outbound <- &meshpv1.ClientMessage{
			Payload: &meshpv1.ClientMessage_ReachabilityReport{ReachabilityReport: report},
		}:
		default:
			c.opts.Reachability.Requeue(reports[i:])
			return
		}
	}
}

// sendPathReport passes on what this device's tunnel currently looks like.
//
// On the heartbeat only, and dropped rather than queued when the writer is behind. This is
// the opposite trade to a reachability report: that one is produced when something has
// already gone wrong and is worth waiting for, while this is a periodic description of a
// state that will be described again in twenty-five seconds. A report that waits is a
// report that arrives stale, and a stale one is worse than none — it is the number an
// operator reads while deciding whether a tunnel is alive.
func (c *Client) sendPathReport(outbound chan<- *meshpv1.ClientMessage) {
	if c.opts.Paths == nil {
		return
	}
	report := c.opts.Paths.Paths()
	if report == nil {
		return
	}
	select {
	case outbound <- &meshpv1.ClientMessage{
		Payload: &meshpv1.ClientMessage_PathReport{PathReport: report},
	}:
	default:
	}
}

// handleRelayToken passes an issued credential on, or records a refusal.
func (c *Client) handleRelayToken(msg *meshpv1.RelayToken) {
	if c.opts.Relay == nil {
		// Nothing asked for this. A server that sent it unprompted is not a reason to end
		// the session (ADR-0008), but it is worth a line: it means the two ends disagree
		// about who starts this exchange.
		c.log.Debug("ignoring a relay token nothing asked for")
		return
	}
	if reason := msg.GetError(); reason != "" {
		// The text crosses a trust boundary from the control plane, which an agent may be
		// pointed at rather than own.
		c.log.Warn("the control plane declined to issue a relay token",
			"reason", logx.Safe(reason))
		c.opts.Relay.TokenRefused(reason)
		return
	}
	if len(msg.GetToken()) == 0 {
		c.opts.Relay.TokenRefused("the control plane sent an empty token")
		return
	}
	expires := time.Unix(msg.GetExpiresAtUnix(), 0)
	c.opts.Relay.SetToken(msg.GetToken(), expires)
	c.log.Info("holding a relay token", "expires_at", expires.UTC().Format(time.RFC3339))
}

// Run keeps a session up until ctx ends, reconnecting when it drops.
func (c *Client) Run(ctx context.Context, applier Applier) error {
	backoff := minBackoff
	for {
		start := time.Now()
		err := c.RunOnce(ctx, applier)
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Terminal. The membership is gone at the control plane, so every reconnection
		// would be refused at the handshake — retrying would turn a clear answer into an
		// endless backoff loop with the reason buried in the first line of it.
		if errors.Is(err, ErrRevoked) {
			return err
		}

		// Moved on purpose. The session was dropped to make the move take effect, which is
		// not a failure, and waiting out a backoff earned by the old address would leave the
		// device without a control channel for no reason.
		if c.takeMove() {
			c.log.Info("reconnecting at the control plane's new address",
				"membership_id", c.opts.MembershipID, "control_url", logx.Safe(c.ControlURL()))
			backoff = minBackoff
			continue
		}

		// A session that lasted a while was healthy, so the next failure should retry
		// promptly rather than inheriting the backoff from an outage that is over.
		if time.Since(start) > time.Minute {
			backoff = minBackoff
		}

		// And one that ended because the lid was shut is not an outage at all. The measure
		// above cannot see that — time.Since does not count the sleep — so it is said here: a
		// laptop that has just woken should be back as soon as it has a network, not after a
		// wait it earned failing to connect before it went to sleep.
		if errors.Is(err, errSlept) {
			backoff = minBackoff
		}

		wait := jitter(backoff)
		// The error can carry text written by the control plane, which an agent may be
		// pointed at rather than own.
		c.log.Info("control channel lost; reconnecting",
			"membership_id", c.opts.MembershipID,
			"retry_in", wait.Round(time.Millisecond),
			"error", logx.SafeError(err))

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.moved:
			// Moved while waiting: the backoff belonged to the old address.
			backoff = minBackoff
			continue
		case <-time.After(wait):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// takeMove reports whether a move happened since the last look, and forgets it.
func (c *Client) takeMove() bool {
	select {
	case <-c.moved:
		return true
	default:
		return false
	}
}

// jitter spreads reconnections out.
//
// Without it, an outage ends with every agent in the fleet reconnecting in the same
// instant — the control plane comes back, is knocked over by its own clients, and the
// cycle repeats. Full jitter over the interval is the cheapest fix.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d))) + d/2
}

// RunOnce establishes one session and serves it until it ends.
func (c *Client) RunOnce(ctx context.Context, applier Applier) error {
	// The address and the means of abandoning it, taken together. A move that lands between
	// reading one and recording the other would otherwise find nothing to drop, and this
	// session would carry on at the old address until it happened to fail.
	c.mu.Lock()
	controlURL, urlErr := c.controlURL, c.urlErr
	if urlErr != nil {
		c.mu.Unlock()
		return urlErr
	}
	sessionCtx, cancel := context.WithCancel(ctx)
	c.drop = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		c.drop = nil
		c.mu.Unlock()
	}()

	// Before the dial, because the dial is where the ping hook goes and the hook is one of the
	// two places a sleep is noticed.
	//
	// slept carries the reason a session ended because this machine slept. Whatever the
	// cancellation looks like from the read loop — a read cut short, a writer stopped — this
	// is what is returned in its place, so Run knows to come straight back.
	slept := make(chan error, 1)
	watch := newSuspendWatch(c.clk)
	endIfSlept := func() bool {
		gap := watch.frozen()
		if gap < suspendThreshold {
			return false
		}
		// Status first. From this moment the session is not one this device can vouch for,
		// and nobody reading `meshp status` should be shown it while it is torn down.
		c.setEstablished(time.Time{})
		select {
		case slept <- fmt.Errorf("%w for %s; the control plane will have stopped counting this session",
			errSlept, gap.Round(time.Second)):
		default:
		}
		cancel()
		return true
	}
	ended := func(err error) error {
		select {
		case why := <-slept:
			return why
		default:
			return err
		}
	}

	// What this process holds in memory, which after a fresh start is nothing.
	//
	// Deliberately not the version persisted on disk. A delta can only be applied to the
	// state it was computed against, and a restarted agent no longer has that state — asking
	// for a delta from a remembered number would fold changes into an empty set and leave the
	// agent quietly missing every peer it knew about, at a version that says it is current.
	conn, err := c.open(sessionCtx, controlURL, c.appliedVersion(),
		// The control plane's liveness probe is a WebSocket ping, answered by the library from
		// inside Read unless this says otherwise (internal/session/liveness.go). It says
		// otherwise after a sleep: a pong is this device vouching that the session is live, and
		// a process that has just been thawed — perhaps only for a moment, in a dark wake — is
		// not in a position to. Ending the session instead lets the next one be honest.
		func(context.Context, []byte) bool { return !endIfSlept() })
	if err != nil {
		return ended(err)
	}
	defer func() {
		_ = conn.CloseNow()
		c.setEstablished(time.Time{})
	}()

	// The other place a sleep is noticed, for a control plane that does not probe or a sleep
	// that ended between probes.
	wakeTicker := time.NewTicker(wakeCheckInterval)
	defer wakeTicker.Stop()
	go func() {
		for {
			select {
			case <-sessionCtx.Done():
				return
			case <-wakeTicker.C:
				if endIfSlept() {
					return
				}
			}
		}
	}()

	// One writer. The heartbeat ticker and the acknowledgement path both produce
	// messages, and concurrent writes to a WebSocket are not allowed.
	outbound := make(chan *meshpv1.ClientMessage, 8)

	writerDone := make(chan error, 1)
	go func() {
		for {
			select {
			case <-sessionCtx.Done():
				writerDone <- nil
				return
			case msg := <-outbound:
				if err := writeClientMessage(sessionCtx, conn, msg); err != nil {
					writerDone <- err
					return
				}
			}
		}
	}()

	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	go func() {
		for {
			select {
			case <-sessionCtx.Done():
				return
			case <-ticker.C:
				select {
				case outbound <- &meshpv1.ClientMessage{
					Payload: &meshpv1.ClientMessage_Heartbeat{Heartbeat: &meshpv1.Heartbeat{
						AppliedStateVersion: c.appliedVersion(),
						SentAtUnixMs:        time.Now().UnixMilli(),
					}},
				}:
				default:
					// The writer is already behind; another heartbeat will not help.
				}

				// A relay token expires while the session stays up, so something has to
				// notice on a timer rather than only when state changes. The heartbeat is
				// already the agent's "still here" tick and needs no goroutine of its own.
				c.maybeRequestRelayToken(outbound)

				// And the reconciler runs on its own timer, so a verdict can be produced
				// with no state delta anywhere near it. Without this, a device on a quiet
				// network would hold the news of its own failover indefinitely.
				c.sendReachabilityReports(outbound)

				// And what the data plane looks like, which nothing else reports. An
				// acknowledgement says a device applied a version; this is the only thing
				// that says whether the tunnel it configured is carrying anything (#117).
				c.sendPathReport(outbound)
			}
		}
	}()

	for {
		select {
		case err := <-writerDone:
			if err != nil {
				return ended(fmt.Errorf("sessionclient: writing: %w", err))
			}
			return ended(errors.New("sessionclient: writer stopped"))
		default:
		}

		readCtx, cancelRead := context.WithTimeout(sessionCtx, readIdleTimeout)
		msg, err := readServerMessage(readCtx, conn)
		cancelRead()
		if err != nil {
			return ended(err)
		}

		switch payload := msg.Payload.(type) {
		case *meshpv1.ServerMessage_Hello:
			// The server's hello is the first moment a session is genuinely established:
			// the dial succeeded and the signature was accepted. A refused connection gets
			// closed before this.
			c.setEstablished(time.Now().UTC())
			h := payload.Hello
			c.log.Info("control channel established",
				"session", h.GetSessionId(),
				"network_id", h.GetNetworkId(),
				"addresses", h.GetAddresses(),
				"server_version", h.GetCurrentStateVersion(),
				"applied_version", c.appliedVersion())

		case *meshpv1.ServerMessage_StateDelta:
			c.handleState(sessionCtx, applier, payload.StateDelta, outbound)
			// State is what first tells this agent a relay exists, so this is the earliest
			// moment worth asking — waiting for the next heartbeat would leave every peer
			// relay-less for up to 25 seconds after a join.
			c.maybeRequestRelayToken(outbound)

			// Applying state ran a reconcile, which is what produces a verdict, so this is
			// the earliest moment there is anything to send.
			c.sendReachabilityReports(outbound)

			// And the interface has just been configured, so this is the earliest the
			// control plane can be told what it looks like. Waiting for the next heartbeat
			// would leave a device that has just joined invisible for up to 25 seconds.
			//
			// It will report no handshakes, because there have not been any yet. That is
			// true and is why the reader applies a grace period before calling it a fault:
			// a tunnel seconds old has not failed, it has not started.
			c.sendPathReport(outbound)

			// Last, and whatever the apply did. Where the control plane says it lives has
			// nothing to do with whether this host could converge its interface, and a device
			// whose tunnel will not come up is exactly one that must not lose its control
			// channel as well.
			c.passOnAnnouncement()

		case *meshpv1.ServerMessage_RelayToken:
			c.handleRelayToken(payload.RelayToken)

		case *meshpv1.ServerMessage_HeartbeatAck:
			if payload.HeartbeatAck.GetStateAvailable() {
				c.log.Debug("server has newer state",
					"server_version", payload.HeartbeatAck.GetCurrentStateVersion(),
					"applied", c.appliedVersion())
			}

		case *meshpv1.ServerMessage_Command:
			if revoke := payload.Command.GetRevoke(); revoke != nil {
				// The reason is written by an administrator and read by whoever finds the
				// machine, so it crosses a trust boundary in both directions.
				c.log.Warn("this device has been revoked from the network",
					"reason", logx.Safe(revoke.GetReason()),
					"wipe_local_state", revoke.GetWipeLocalState())
				if c.opts.Revoked != nil {
					c.opts.Revoked.Revoked(revoke.GetReason(), revoke.GetWipeLocalState())
				}
				// The server closes the connection after this. Returning rather than
				// waiting for the read to fail keeps the reason as the reported cause.
				return ErrRevoked
			}
			c.log.Info("received a command", "command", fmt.Sprintf("%T", payload.Command.Payload))

		default:
			// A newer control plane may send something this agent has never heard of,
			// and that must not end the session (ADR-0008).
			c.log.Debug("ignoring an unhandled server message", "type", fmt.Sprintf("%T", msg.Payload))
		}
	}
}

// handleState folds a delta into the desired state, applies it and acknowledges.
func (c *Client) handleState(ctx context.Context, applier Applier, delta *meshpv1.StateDelta, outbound chan<- *meshpv1.ClientMessage) {
	previous := c.appliedVersion()

	// Refusing a delta we cannot apply, rather than applying it to the wrong base. A
	// delta whose from_version is not what this agent holds would produce a peer set that
	// matches neither version while claiming to be the newer one — drift that nothing
	// downstream can detect, because the version numbers would agree.
	if from := delta.GetFromVersion(); from != 0 && from != previous {
		c.log.Warn("refusing a delta computed against a different version",
			"delta_from", from, "have", previous, "delta_to", delta.GetToVersion())
		select {
		case outbound <- &meshpv1.ClientMessage{Payload: &meshpv1.ClientMessage_StateAck{StateAck: &meshpv1.StateAck{
			AppliedVersion:      previous,
			Error:               fmt.Sprintf("delta from version %d cannot be applied to version %d", from, previous),
			UnappliedComponents: []string{"peers"},
		}}}:
		case <-ctx.Done():
		}
		return
	}

	snapshot := delta.GetFromVersion() == 0

	// Folded under the lock; handed over as a copy. The applier may keep what it is given
	// for as long as it likes — the reconciler will, to diff the next state against it —
	// and the next delta must not reach back into it.
	c.mu.Lock()
	c.state.Apply(delta)
	target := c.state.Clone()
	c.mu.Unlock()

	ack := &meshpv1.StateAck{AppliedVersion: target.Version()}
	unapplied, err := applier.Apply(ctx, target)
	if err != nil {
		// Reported as *not* applied, and the folded state is rolled back to the version
		// that was actually in force. Claiming a version we failed to reach would make the
		// one metric that shows a broken agent show a healthy one.
		c.mu.Lock()
		c.state.SetVersion(previous)
		c.mu.Unlock()
		ack.AppliedVersion = previous
		ack.Error = err.Error()
		ack.UnappliedComponents = unapplied
		c.log.Error("could not apply desired state",
			"version", delta.GetToVersion(), "error", err, "unapplied", unapplied)
	} else {
		ack.UnappliedComponents = unapplied
		c.log.Info("applied desired state",
			"version", target.Version(),
			"snapshot", snapshot,
			"upserted", len(delta.GetUpsertPeers()),
			"removed", len(delta.GetRemovePeerKeys()),
			"peers", target.Len())
	}

	select {
	case outbound <- &meshpv1.ClientMessage{Payload: &meshpv1.ClientMessage_StateAck{StateAck: ack}}:
	case <-ctx.Done():
	}
}

// passOnAnnouncement tells whoever listens that desired state names a different address.
//
// Compared after normalising, so an announcement that differs from the current address only
// by a trailing slash is the same address and says nothing. One that will not validate is
// passed on regardless: refusing it, and saying why, is the receiver's job.
//
// Naming nowhere else, after having named somewhere, is news too. It is the operator taking
// the announcement back, and an agent not told would go on trying the old one.
func (c *Client) passOnAnnouncement() {
	if c.opts.Announcements == nil {
		return
	}
	c.mu.Lock()
	announced := c.state.ControlPlane().GetUrl()
	if normalised, err := controlurl.Validate(announced); err == nil && normalised == c.controlURL {
		announced = ""
	}
	nothingNew := announced == "" && c.outstanding == ""
	c.outstanding = announced
	c.mu.Unlock()
	if nothingNew {
		return
	}
	c.opts.Announcements.ControlPlaneAnnounced(announced)
}

// open fetches a challenge from controlURL, dials the control channel there and sends a hello
// signed with this device's identity.
//
// Shared by RunOnce and Verify so that verifying an address exercises exactly the handshake a
// real session will use there. A separate, simpler check — an HTTP request that answers —
// would pass for an address that can never hold a session, which is the one thing it exists
// to rule out.
//
// onPing decides whether a liveness probe is answered; nil answers them all.
func (c *Client) open(ctx context.Context, controlURL string, applied uint64,
	onPing func(context.Context, []byte) bool) (*websocket.Conn, error) {
	challenge, err := c.fetchChallenge(ctx, controlURL)
	if err != nil {
		return nil, fmt.Errorf("sessionclient: challenge: %w", err)
	}

	wsURL := toWebSocketURL(controlURL) + "/api/v1/session"
	dialCtx, cancelDial := context.WithTimeout(ctx, dialTimeout)
	conn, upgradeResp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient:      c.httpc,
		CompressionMode: websocket.CompressionDisabled,
		OnPingReceived:  onPing,
	})
	cancelDial()
	if upgradeResp != nil && upgradeResp.Body != nil {
		// The handshake has already consumed it; closing releases the reader.
		_ = upgradeResp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("sessionclient: dialling %s: %w", wsURL, err)
	}
	conn.SetReadLimit(maxMessageBytes)

	hello := &meshpv1.ClientMessage{
		Payload: &meshpv1.ClientMessage_Hello{Hello: &meshpv1.ClientHello{
			IdentityPublicKey:   c.opts.Identity.Public,
			Challenge:           challenge,
			ChallengeSignature:  c.opts.Identity.Sign(challenge),
			MembershipId:        c.opts.MembershipID.String(),
			AgentVersion:        c.opts.AgentVersion,
			Os:                  c.opts.OS,
			OsVersion:           c.opts.OSVersion,
			Hostname:            c.opts.Hostname,
			AppliedStateVersion: applied,
			Capabilities:        Capabilities(c.opts.CanFilter),
		}},
	}
	if err := writeClientMessage(ctx, conn, hello); err != nil {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("sessionclient: sending hello: %w", err)
	}
	return conn, nil
}

// Verify opens one authenticated session at opts.ControlURL, and closes it again.
//
// It is how an agent decides whether an address can be trusted with its configuration before
// it persists it (ADR-0034), and it is the real handshake rather than a resemblance of one: a
// challenge fetched there, signed with this device's identity key, sent in a hello, and
// answered with a ServerHello. Anything short of the ServerHello is a failure — an address
// that answers HTTP, or opens a WebSocket and then refuses the signature, cannot hold this
// device's session and must not become the only address it knows.
//
// The ServerHello has to name this membership, and — when networkID is not zero — the network
// this device already knows it is in. The network is not in anything the device sent, so a
// control plane that names the right one is answering from this deployment's records; one that
// names another is somebody else's, and moving to it would strand the device in a deployment
// that does not know it. A consistency check, not a secret: network ids are not confidential,
// and what authorises a move is the session an announcement arrived on, or somebody with the
// daemon's socket on the device (ADR-0034).
//
// The session it opens is a real one, and that has a cost worth knowing. Where the new address
// fronts the same control plane as the old one, opening it replaces the session this device
// already holds there, and the agent's own client reconnects. Nothing in the data plane notices
// (Invariant 15), and the agent is about to move anyway.
func Verify(ctx context.Context, opts Options, networkID uuid.UUID) error {
	c := New(opts)
	controlURL, err := c.target()
	if err != nil {
		return err
	}

	// Zero, as a device that has applied nothing would say. This session is never going to
	// apply anything, and claiming a version would ask the control plane for a delta against
	// state this probe does not hold.
	conn, err := c.open(ctx, controlURL, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.CloseNow() }()

	readCtx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	var hello *meshpv1.ServerHello
	for seen := 0; hello == nil; seen++ {
		msg, err := readServerMessage(readCtx, conn)
		if err != nil {
			// The control plane closes a connection whose hello it will not accept with a
			// policy violation, deliberately without saying which check failed.
			if websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
				return fmt.Errorf("%w at %s", ErrRefused, controlURL)
			}
			return fmt.Errorf("sessionclient: waiting for %s to accept this device: %w", controlURL, err)
		}
		// Not necessarily the first thing to arrive. A control plane older than this agent
		// queued the welcome and the first state together and wrote whichever its loop picked
		// first — so a state ahead of the welcome is no refusal, and is passed over. Not
		// indefinitely: something that never welcomes this device has not accepted it.
		if hello = msg.GetHello(); hello == nil && seen >= maxBeforeWelcome {
			return fmt.Errorf("%w at %s: it sent %d messages and never welcomed this device",
				ErrRefused, controlURL, seen+1)
		}
	}
	if got := hello.GetMembershipId(); got != opts.MembershipID.String() {
		return fmt.Errorf("%w at %s: it answered for membership %s, not this device's %s",
			ErrRefused, controlURL, logx.Safe(got), opts.MembershipID)
	}
	if networkID != uuid.Nil && hello.GetNetworkId() != networkID.String() {
		return fmt.Errorf("%w at %s: it placed this device in network %s, not %s — it is not the deployment this device belongs to",
			ErrRefused, controlURL, logx.Safe(hello.GetNetworkId()), networkID)
	}

	_ = conn.Close(websocket.StatusNormalClosure, "verified")
	return nil
}

// fetchChallenge asks the control plane at controlURL for something to sign.
func (c *Client) fetchChallenge(ctx context.Context, controlURL string) ([]byte, error) {
	body, _ := json.Marshal(map[string]string{
		"identity_public_key": base64.StdEncoding.EncodeToString(c.opts.Identity.Public),
		"membership_id":       c.opts.MembershipID.String(),
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		controlURL+"/api/v1/session/challenge", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("control plane returned %d: %s", resp.StatusCode, strings.TrimSpace(string(payload)))
	}

	var out struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("decoding challenge: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(out.Challenge)
	if err != nil {
		return nil, fmt.Errorf("challenge is not valid base64: %w", err)
	}
	return raw, nil
}

// toWebSocketURL converts an http(s) control URL to its ws(s) equivalent.
func toWebSocketURL(controlURL string) string {
	switch {
	case strings.HasPrefix(controlURL, "https://"):
		return "wss://" + strings.TrimPrefix(controlURL, "https://")
	case strings.HasPrefix(controlURL, "http://"):
		return "ws://" + strings.TrimPrefix(controlURL, "http://")
	default:
		return controlURL
	}
}

func readServerMessage(ctx context.Context, conn *websocket.Conn) (*meshpv1.ServerMessage, error) {
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, fmt.Errorf("sessionclient: expected a binary frame, got %v", typ)
	}
	var msg meshpv1.ServerMessage
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("sessionclient: malformed message: %w", err)
	}
	return &msg, nil
}

func writeClientMessage(ctx context.Context, conn *websocket.Conn, msg *meshpv1.ClientMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return conn.Write(writeCtx, websocket.MessageBinary, data)
}
