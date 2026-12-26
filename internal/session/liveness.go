package session

import (
	"context"
	"errors"
	"time"

	"github.com/coder/websocket"

	dbgen "github.com/meshpnet/meshp/internal/store/gen"
)

// How the control plane decides that a device is still there.
//
// It used to wait to be told. readIdleTimeout ends a session after ninety seconds in which no
// complete message arrived, and every message an agent sends is written by the agent's own
// goroutines: the heartbeat ticker, and the read loop's acknowledgements and reports. So each
// one bought another ninety seconds, at a moment the agent chose. Nothing below the agent
// could buy any: a TCP keepalive carries no bytes, and the server's read only ever returns a
// whole WebSocket message, inside TLS, which no kernel writes on a process's behalf. Neither
// end sent WebSocket pings, and a ping answered inside a read would not have moved its
// deadline anyway, because the deadline is fixed when the read begins.
//
// That makes the 9m35s a closed MacBook spent reading as connected on 2026-08-31
// (docs/testing/macos-laptop.md, check 5) a statement about the agent rather than the socket:
// something kept running the heartbeat ticker often enough to land a message inside every
// ninety-second window for eight minutes after the lid shut. The ticker runs on Go's
// monotonic clock, which on macOS is mach_absolute_time and does not advance while the
// machine sleeps but does while macOS briefly wakes it with the display off — a dark wake,
// Power Nap — so it fires every twenty-five seconds of time the machine was awake, and a
// heartbeat that leaves in one of those wakes restarts the server's clock. Whether that was
// dark wakes or a sleep that began late is not measured; either way, a bound the agent can
// extend is not a bound.
//
// So the server asks. Every livenessInterval it sends a WebSocket ping and needs the pong
// within livenessTimeout, both measured on its own clock, and an agent that has not answered
// is not connected however recently it last wrote.

const (
	// livenessInterval is how long the server waits after one answered probe before sending
	// the next.
	livenessInterval = 15 * time.Second

	// livenessTimeout is how long an agent has to answer.
	//
	// Generous on purpose. An agent answers from its read loop, and every agent shipped so far
	// applies state on that same loop, so an apply that runs long holds the answer up — as
	// does a hotspot retransmitting the ping. Thirty seconds is longer than either should take,
	// and a device that cannot answer for that long is not one the control plane can configure.
	livenessTimeout = 30 * time.Second
)

// LivenessBound is the longest a device can go on reading as connected after its agent last
// answered: one interval before it is asked again, and one timeout waiting for the answer.
//
// This is the number the documentation states, and it holds whatever the device's sleep does,
// because both halves are measured here. A test holds a session to it with the two shortened.
const LivenessBound = livenessInterval + livenessTimeout

// errUnanswered is a probe that went unanswered, as opposed to one cut short because the
// session was already ending for some other reason.
var errUnanswered = errors.New("session: the agent did not answer a liveness probe")

// probeLiveness asks the agent to prove it is running until it fails to, or the session ends.
//
// A WebSocket ping rather than a message of this protocol's own, because of who answers it.
// The pong is written by the agent's websocket library from inside its Read, so it exists only
// while the agent's process is scheduled and its read loop is reading — not while the kernel
// merely holds the socket open, which is all a sleeping laptop's kernel does. It travels inside
// TLS, so nothing between the two ends can answer on the agent's behalf. And every agent ever
// shipped answers it already: each has used github.com/coder/websocket, which answers pings by
// default, since the control channel's first commit. A control plane running this holds every
// deployed agent to the bound without an agent upgrade, and an agent upgraded first meets a
// server that never pings and loses nothing by it.
//
// The pong is read on this side by readLoop, so this inherits that loop's worst case: its
// handlers are short database calls, and a database stalled for longer than livenessTimeout ends
// sessions that would otherwise have hung with it.
//
// Reports only an unanswered probe. A ping that fails because the connection is already closing
// is the other path's to report, and naming it here would put a liveness failure in the log of
// every session that ended normally.
//
// An answer is also what renews the session's lease (ADR-0037), and nothing else is: renewing on
// anything the agent sends unprompted would hand back the clock this replaced.
func (s *Server) probeLiveness(ctx context.Context, conn *websocket.Conn, sess *Session, unanswered chan<- error) {
	timer := time.NewTimer(s.livenessInterval)
	defer timer.Stop()

	// The handshake opened the lease moments ago, on the hello.
	renewed := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Closed():
			return
		case <-timer.C:
		}

		pingCtx, cancel := context.WithTimeout(ctx, s.livenessTimeout)
		err := conn.Ping(pingCtx)
		timedOut := errors.Is(pingCtx.Err(), context.DeadlineExceeded)
		cancel()
		if err != nil {
			if timedOut && ctx.Err() == nil {
				unanswered <- errUnanswered
			}
			return
		}
		// Before the write, so a slow database delays the record of this answer and not the
		// next question.
		timer.Reset(s.livenessInterval)

		if time.Since(renewed) >= s.renewAfter() && s.renewLease(ctx, sess) {
			renewed = time.Now()
		}
	}
}

// The lease (ADR-0037).
//
// This process ends a session within the bound once its agent stops answering, and clears the
// session's row on the way out — but only if the way out runs and its write lands. A replica
// that crashes runs none of it; one that restarts does not wait for hijacked connections, which
// every session is; a teardown write can fail. Each left the device reading as connected until
// it next connected (#251). So the row also says how long this replica vouches for it, and only
// an answered probe renews that. A replica that stops, for whatever reason, stops renewing, and
// the row lapses by itself — which, unlike a sweep at startup, needs nobody to know which
// sessions were whose.
//
// It vouches for the bound from the answer it records: the moment this replica would give up
// on the agent itself, since the next probe goes out livenessInterval after that answer and is
// abandoned livenessTimeout later. So whether its holder lives or not, a row never reads as
// connected for longer after the last answer written into it than a living holder would allow.

// leaseFor is how far ahead each write vouches.
func (s *Server) leaseFor() time.Duration { return s.livenessInterval + s.livenessTimeout }

// renewAfter is how long an answer may go unrecorded.
//
// One and a half probe intervals: past one answered round and short of two, so a healthy
// session writes on every second answer rather than every one — one write per connected device
// every thirty seconds at the defaults, about seventeen a second for five hundred devices.
// What that saves is paid for in margin. A lease written on one answer must last until the
// write two answers later, and outlives it by the bound less two rounds, fifteen seconds at the
// defaults: an answer later than that lets the row lapse on other replicas while this one still
// holds the session. Only an agent already answering slowly pays it, and only until its next
// answer is written.
func (s *Server) renewAfter() time.Duration { return s.livenessInterval * 3 / 2 }

// renewLease records that the agent just answered, and reports whether the record was made.
//
// A failure is not fatal and is logged quietly. The session is no less alive for it; the row
// lapses if failures continue, which is the truth as far as anyone reading the database can
// tell; and a database that is down would otherwise produce a warning per device per renewal.
func (s *Server) renewLease(ctx context.Context, sess *Session) bool {
	writeCtx, cancel := context.WithTimeout(ctx, s.livenessInterval)
	defer cancel()
	if _, err := s.store.Queries().RenewSessionLease(writeCtx, dbgen.RenewSessionLeaseParams{
		MembershipID: sess.MembershipID,
		LeaseMs:      s.leaseFor().Milliseconds(),
		SessionID:    ptrString(sess.ID),
	}); err != nil {
		s.log.Debug("could not renew the session's lease", "session", sess.ID, "error", err)
		return false
	}
	return true
}
