package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/meshpnet/meshp/internal/agentapi"
	"github.com/meshpnet/meshp/internal/agentstate"
	"github.com/meshpnet/meshp/internal/controlurl"
	"github.com/meshpnet/meshp/internal/logx"
	"github.com/meshpnet/meshp/internal/sessionclient"
	"github.com/meshpnet/meshp/internal/version"
)

// Moving a control plane (ADR-0034).
//
// A device learns a new address one of two ways: somebody on the device runs
// `meshp set-control-url`, or the control plane it is talking to announces one in desired
// state. Both end in adopt, and adopt has one rule that everything here exists to keep: the
// new address is written down only after this device has held an authenticated session there.
// A typo, a host that is not up yet, a different deployment, a certificate that does not
// verify — each of those fails the session, and the device goes on using the address it had.
// Nothing here can leave a device knowing only an address that cannot configure it.

const (
	// verifyTimeout bounds the authenticated session that proves an address. It covers a
	// challenge, a dial and a welcome, each with its own shorter limit; this is the ceiling
	// on all of them together, and on how long somebody at a terminal waits to be told no.
	verifyTimeout = 30 * time.Second

	// defaultMoveRetryMin and defaultMoveRetryMax bound how often an announced address that
	// would not hold a session is tried again. Not sooner: a fleet retrying a control plane
	// that is not up yet every few seconds is a load problem the operator caused by announcing
	// early. Not never: announcing before the new address answers is a reasonable order to do
	// a move in. The agent carries its own copy, so a test can shorten them for one agent
	// without writing to something every other goroutine reads.
	defaultMoveRetryMin = time.Minute
	defaultMoveRetryMax = 30 * time.Minute
)

// errWillNotMove marks a refusal that waiting will not change: an address that is not a
// control URL at all, or one that would take TLS away. Retrying it would be a loop with the
// same answer every time.
var errWillNotMove = errors.New("meshpd: not moving there")

// SetControlURL implements agentapi.Handler: `meshp set-control-url`.
//
// Validated exactly as join validates, because the same thing is at stake — this is where the
// device will get its configuration from. Then verified, then persisted, in that order.
func (a *agent) SetControlURL(ctx context.Context, req agentapi.SetControlURLRequest) (agentapi.SetControlURLResponse, error) {
	target, err := controlurl.Validate(req.ControlURL)
	if err != nil {
		return agentapi.SetControlURLResponse{}, err
	}
	memberships, err := a.membershipsToMove(req.NetworkID)
	if err != nil {
		return agentapi.SetControlURLResponse{}, err
	}
	changes, err := a.adopt(ctx, memberships, target, "set on this device")
	if err != nil {
		return agentapi.SetControlURLResponse{}, err
	}
	return agentapi.SetControlURLResponse{Memberships: changes}, nil
}

// membershipsToMove picks what a move applies to.
//
// Every membership when none is named, but only if they all share one control plane. A device
// can hold memberships in several deployments (ADR-0004), and one of them moving says nothing
// about the others: moving them all would point a membership at a control plane that has never
// heard of it, and verification would refuse — so the command would fail for a reason that
// looks like the new address being wrong. Asking for the network says what is actually wrong.
func (a *agent) membershipsToMove(networkID uuid.UUID) ([]agentstate.Membership, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	all := a.membershipsLocked()
	if len(all) == 0 {
		return nil, errors.New("this device is not in any network yet; 'meshp join --control-url' sets the address for a new one")
	}
	if networkID != uuid.Nil {
		for _, m := range all {
			if m.NetworkID == networkID {
				return []agentstate.Membership{m}, nil
			}
		}
		return nil, fmt.Errorf("this device is not in network %s; 'meshp status' lists the networks it is in", networkID)
	}

	planes := map[string][]string{}
	for _, m := range all {
		planes[m.ControlURL] = append(planes[m.ControlURL], m.NetworkID.String())
	}
	if len(planes) > 1 {
		var each []string
		for _, m := range all {
			each = append(each, fmt.Sprintf("network %s at %s", m.NetworkID, m.ControlURL))
		}
		return nil, fmt.Errorf("this device's networks use %d different control planes, so say which network moved with --network: %s",
			len(planes), strings.Join(each, "; "))
	}
	return all, nil
}

// followAnnouncement acts on an address the control plane announced for itself.
//
// Stricter than the command on the device in one way, and it is the one ADR-0034 turns on: an
// announcement may not move a device from https to plaintext. It arrives over the network, and
// what it would remove is the server authentication on the channel that configures this
// device. Somebody on the device can still make that change with set-control-url, as they can
// with join; the network cannot make it for them.
func (a *agent) followAnnouncement(ctx context.Context, membershipID uuid.UUID, announced string) error {
	target, err := controlurl.Validate(announced)
	if err != nil {
		return fmt.Errorf("%w: %w", errWillNotMove, err)
	}

	a.mu.Lock()
	var (
		m     agentstate.Membership
		found bool
	)
	for _, candidate := range a.membershipsLocked() {
		if candidate.MembershipID == membershipID {
			m, found = candidate, true
		}
	}
	a.mu.Unlock()
	if !found {
		return fmt.Errorf("%w: this device no longer holds membership %s", errWillNotMove, membershipID)
	}
	if m.ControlURL == target {
		return nil
	}
	if scheme(m.ControlURL) == "https" && scheme(target) != "https" {
		return fmt.Errorf("%w: %s would replace %s with plaintext, and an announcement may not take TLS away; "+
			"if that is really intended, run 'meshp set-control-url' on the device", errWillNotMove, target, m.ControlURL)
	}

	_, err = a.adopt(ctx, []agentstate.Membership{m}, target, "announced by the control plane at "+m.ControlURL)
	return err
}

// adopt moves memberships to target, if and only if each can hold a session there.
//
// All or nothing. Every membership is verified before any is written down, so a move that
// half succeeds cannot leave a device split between two addresses for one deployment with the
// operator told it failed.
func (a *agent) adopt(ctx context.Context, memberships []agentstate.Membership, target, why string) ([]agentapi.ControlURLChange, error) {
	// One move at a time. A command typed on the device and an announcement arriving together
	// would otherwise race to write the state file, and the loser's address would be the one
	// in force while the winner's was the one on disk.
	a.moveMu.Lock()
	defer a.moveMu.Unlock()

	// Read again under the move lock: whatever was passed in may have been moved by whoever
	// held it last.
	a.mu.Lock()
	if a.state == nil {
		a.mu.Unlock()
		return nil, errors.New("this device has no local state")
	}
	identity, err := a.state.Identity()
	current := make([]agentstate.Membership, 0, len(memberships))
	for _, wanted := range memberships {
		for _, m := range a.state.Memberships {
			if m.MembershipID == wanted.MembershipID {
				current = append(current, m)
			}
		}
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}

	var changes []agentapi.ControlURLChange
	var pending []agentstate.Membership
	for _, m := range current {
		if m.ControlURL == target {
			changes = append(changes, agentapi.ControlURLChange{
				MembershipID: m.MembershipID, NetworkID: m.NetworkID, From: m.ControlURL, To: target,
			})
			continue
		}
		pending = append(pending, m)
	}
	if len(pending) == 0 {
		return changes, nil
	}

	// Verified before anything is written, and concurrently so that a device in several
	// networks of one deployment waits for the slowest answer rather than the sum of them.
	verifyCtx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	canFilter := a.ensureFilter() != nil
	failures := make([]error, len(pending))
	var wg sync.WaitGroup
	for i, m := range pending {
		wg.Add(1)
		go func() {
			defer wg.Done()
			failures[i] = sessionclient.Verify(verifyCtx, sessionclient.Options{
				ControlURL:   target,
				Identity:     identity,
				MembershipID: m.MembershipID,
				AgentVersion: version.Version(),
				OS:           runtime.GOOS,
				Hostname:     hostname(),
				CanFilter:    canFilter,
				Log:          a.log,
			}, m.NetworkID)
		}()
	}
	wg.Wait()

	var refused []error
	for i, err := range failures {
		if err != nil {
			refused = append(refused, fmt.Errorf("network %s: %w", pending[i].NetworkID, err))
		}
	}
	if len(refused) > 0 {
		return nil, fmt.Errorf("still using %s: this device could not hold an authenticated session at %s: %w",
			pending[0].ControlURL, target, errors.Join(refused...))
	}

	// Verified. Now written down, and only then used: a move this process acted on and did
	// not record would be undone by the next restart, back to an address that may by then
	// have stopped answering.
	moved := make(map[uuid.UUID]string, len(pending))
	for _, m := range pending {
		moved[m.MembershipID] = m.ControlURL
	}
	a.mu.Lock()
	for i := range a.state.Memberships {
		if _, ok := moved[a.state.Memberships[i].MembershipID]; ok {
			a.state.Memberships[i].ControlURL = target
		}
	}
	if err := agentstate.Save(a.stateDir, a.state); err != nil {
		for i := range a.state.Memberships {
			if previous, ok := moved[a.state.Memberships[i].MembershipID]; ok {
				a.state.Memberships[i].ControlURL = previous
			}
		}
		a.mu.Unlock()
		return nil, fmt.Errorf("still using %s: %s held a session for this device, but the change could not be recorded in %s: %w",
			pending[0].ControlURL, target, a.stateDir, err)
	}
	handles := make([]*sessionHandle, 0, len(pending))
	for id := range moved {
		if handle, ok := a.running[id]; ok {
			handles = append(handles, handle)
		}
	}
	a.mu.Unlock()

	// The running sessions follow. Nothing in the data plane is touched: the relay attachment
	// and the interface are untouched by where configuration comes from (Invariant 15), and
	// the only thing a full tunnel needs to know is which address to keep outside it.
	for _, handle := range handles {
		if err := handle.client.MoveTo(target); err != nil {
			// Already validated twice, so this is a bug rather than a condition. Said, and the
			// next start picks the recorded address up regardless.
			a.log.Error("could not move a running session", "error", logx.SafeError(err))
		}
		if reconciler := handle.applier.reconciler; reconciler != nil {
			reconciler.SetControlURL(target)
			go handle.applier.reconcile(a.ctx)
		}
	}

	for _, m := range pending {
		a.log.Warn("this device now gets its configuration from a new address",
			"network_id", m.NetworkID, "from", logx.Safe(m.ControlURL), "to", logx.Safe(target), "why", logx.Safe(why))
		changes = append(changes, agentapi.ControlURLChange{
			MembershipID: m.MembershipID, NetworkID: m.NetworkID, From: m.ControlURL, To: target, Changed: true,
		})
	}
	return changes, nil
}

// scheme is a validated control URL's scheme.
func scheme(controlURL string) string {
	parsed, err := url.Parse(controlURL)
	if err != nil {
		return ""
	}
	return parsed.Scheme
}

// controlMover hears what one membership's control plane announces and acts on it.
//
// One per supervised session, beside the revoker and for the same reason: a device in several
// networks has a control plane per membership, and one of them moving says nothing about the
// others.
type controlMover struct {
	agent        *agent
	membershipID uuid.UUID
	log          *slog.Logger
	wake         chan struct{}

	mu      sync.Mutex
	wanted  string
	refusal string
}

func newControlMover(a *agent, membershipID uuid.UUID, log *slog.Logger) *controlMover {
	return &controlMover{agent: a, membershipID: membershipID, log: log, wake: make(chan struct{}, 1)}
}

// ControlPlaneAnnounced implements sessionclient.Announcements.
//
// Called with every delta while an announcement stands, so only a change wakes anything. The
// same address arriving again is not a reason to try sooner than the backoff says — a fleet
// that retried on every delta would be retrying at the rate its network changes.
//
// Empty is the announcement withdrawn. That wakes the loop as well, and waking is what
// abandons the retry it was waiting on.
func (m *controlMover) ControlPlaneAnnounced(announced string) {
	m.mu.Lock()
	news := announced != m.wanted
	if news {
		m.wanted, m.refusal = announced, ""
	}
	m.mu.Unlock()
	if !news {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// pending is the announced address this membership has not moved to, and why, if it has not.
func (m *controlMover) pending() (announced, refusal string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wanted, m.refusal
}

// run acts on announcements until the session ends.
func (m *controlMover) run(ctx context.Context) {
	retryMin, retryMax := m.agent.moveRetryMin, m.agent.moveRetryMax
	backoff := retryMin
	var retry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			backoff = retryMin
		case <-retry:
		}
		retry = nil

		m.mu.Lock()
		announced := m.wanted
		m.mu.Unlock()
		if announced == "" {
			continue
		}

		err := m.agent.followAnnouncement(ctx, m.membershipID, announced)
		if ctx.Err() != nil {
			return
		}

		m.mu.Lock()
		if m.wanted != announced {
			// Superseded while it was being tried. The newer one has already woken this loop.
			m.mu.Unlock()
			continue
		}
		if err == nil {
			m.wanted, m.refusal = "", ""
			m.mu.Unlock()
			continue
		}
		m.refusal = err.Error()
		m.mu.Unlock()

		// The address is written by a control plane, which an agent may be pointed at rather
		// than own, so it is bounded before it reaches a log.
		if errors.Is(err, errWillNotMove) {
			m.log.Warn("not moving to the address the control plane announced",
				"control_url", logx.Safe(announced), "reason", logx.SafeError(err))
			continue
		}
		wait := spread(backoff)
		m.log.Warn("the control plane announced a new address and this device could not hold a session there; staying where it is",
			"control_url", logx.Safe(announced), "error", logx.SafeError(err), "retry_in", wait.Round(time.Second))
		retry = time.After(wait)
		if backoff *= 2; backoff > retryMax {
			backoff = retryMax
		}
	}
}

// spread jitters a retry interval, so a fleet told about the same address does not come back
// to it in the same second.
func spread(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d))) + d/2
}
