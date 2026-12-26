package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/meshpnet/meshp/internal/httpx"
	"github.com/meshpnet/meshp/internal/relayhealth"
	"github.com/meshpnet/meshp/internal/store"
)

// handleListRelays answers what relays this deployment offers, whether each is taking new
// sessions, whether each is up, and whether a drained one has emptied.
//
// Draining and disabled relays are included, because "did that drain actually take" is the
// question this list is opened to answer — and since ADR-0036 it can answer it rather than
// leaving the operator to judge.
//
// Shaped the way the overview is (ADR-0023), because the commercial layer builds on this API
// rather than on a page: facts beside the verdicts drawn from them, the verdicts computed
// here against one instant that the response names, and what is wrong carried as faults with
// stable codes. A consumer that decided for itself how long a silence makes a relay down
// would disagree with this one about the same relay at the same moment.
func (s *Server) handleListRelays(w http.ResponseWriter, r *http.Request) {
	relays, err := s.store.ListRelays(r.Context())
	if err != nil {
		s.respondError(w, r, err)
		return
	}

	// One instant for every judgement below, and the one as_of names.
	now := s.cfg.Clock.Now().UTC()
	faultCount := 0

	out := make([]map[string]any, 0, len(relays))
	for _, relay := range relays {
		judged := relayhealth.Judge(relay, now)
		faults := relayFaults(relay, judged)
		faultCount += len(faults)

		entry := map[string]any{
			"relay":      relay.Slug,
			"endpoints":  relay.Endpoints,
			"state":      relay.State,
			"created_at": relay.CreatedAt.UTC(),

			// up, silent or unknown. Never "down": the control plane can tell that a relay
			// has stopped answering it, and not why (relayhealth.Silent says what it cannot
			// tell apart).
			"health": judged.Health,

			// Every field below is always present, and null means "not known" rather than
			// "none". A relay that has never answered — one older than the question, say —
			// has no last_seen_at, no session count and no answer to whether it has drained,
			// and a consumer that read a missing count as zero would be told a relay was
			// empty that nobody has looked inside.
			"last_seen_at": nil,
			"sessions":     nil,
			"drained":      nil,

			// Always a list, as on the overview, so a consumer never distinguishes absent
			// from empty before deciding whether anything is wrong.
			"faults": faults,
		}
		if relay.LastSeenAt != nil {
			entry["last_seen_at"] = relay.LastSeenAt.UTC()
		}
		if judged.Sessions != nil {
			entry["sessions"] = *judged.Sessions
		}
		if judged.Drained != nil {
			entry["drained"] = *judged.Drained
		}
		out = append(out, entry)
	}

	httpx.WriteJSON(w, s.log, http.StatusOK, map[string]any{
		"as_of":  now,
		"relays": out,
		// Every fault across the deployment's relays, counted once, for a roll-up that
		// wants a number without walking the list.
		"fault_count": faultCount,
	})
}

// Relay fault codes. Stable, like the overview's: a consumer may key alerts on them.
const (
	// faultRelaySilent is a relay agents are still being told to use that has stopped
	// answering.
	faultRelaySilent = "relay_silent"
)

// relayFaults is what is wrong with one relay.
//
// Only a relay still being handed out can be at fault. A draining or disabled one going
// silent is very often an operator having switched it off, which is the end of the process
// draining exists for rather than a problem with it — its health still says silent, and
// "drained" says null, which is the honest answer to whether it emptied first.
//
// Unknown is not a fault either. It is what an upgrade looks like when the control plane
// arrives before the relay, and an upgrade must not read as an outage.
func relayFaults(relay store.Relay, judged relayhealth.Judgement) []Fault {
	faults := make([]Fault, 0, 1)
	if relay.State == store.RelayActive && judged.Health == relayhealth.Silent {
		faults = append(faults, Fault{
			Code: faultRelaySilent,
			Message: fmt.Sprintf("has not answered the control plane for %s, and agents are "+
				"still being told to use it: it is down, unreachable from the control plane, or "+
				"older than the control plane", judged.SilentFor.Round(time.Second)),
		})
	}
	return faults
}

// handleSetRelayState takes a relay out of service, or puts it back.
//
// Its own sub-resource rather than a field on a general relay update, for the reason the
// egress setting gives: it is the one thing here that changes what devices do, a PUT naming
// it in the path cannot be made by accident, and it reads unambiguously in an access log.
func (s *Server) handleSetRelayState(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("relay")
	if slug == "" {
		httpx.Error(w, s.log, http.StatusBadRequest, "bad_request", "name a relay")
		return
	}

	var body struct {
		State string `json:"state"`
	}
	if err := decode(w, r, &body); err != nil {
		httpx.Error(w, s.log, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	relay, err := s.store.SetRelayState(r.Context(), store.SetRelayStateRequest{
		Slug:     slug,
		State:    body.State,
		Actor:    s.actor(r),
		SourceIP: requestAddr(r),
	})
	switch {
	case errors.Is(err, store.ErrNoSuchRelay):
		httpx.Error(w, s.log, http.StatusNotFound, "no_such_relay",
			"no relay by that name; MESHP_RELAYS is what names them")
		return
	case errors.Is(err, store.ErrBadRelayState):
		httpx.Error(w, s.log, http.StatusBadRequest, "bad_request",
			"state must be active, draining or disabled")
		return
	case err != nil:
		s.respondError(w, r, err)
		return
	}

	// Every network, because a relay belongs to the deployment rather than to one of them.
	// Without this an agent already at head is never asked for state again and keeps using
	// a relay it should be letting go of — the drain would be recorded and never delivered.
	//
	// A fan-out, and an acceptable one: this is a rare, deliberate act by an operator, and
	// the alternative is a relay list that only takes effect when something else happens to
	// change in each network.
	s.tellEveryNetwork(r)

	s.log.Info("relay state changed", "relay", relay.Slug, "state", relay.State)
	httpx.WriteJSON(w, s.log, http.StatusOK, map[string]any{
		"relay": relay.Slug,
		"state": relay.State,
		// Said plainly, because "draining" does not mean what an operator might assume and
		// the difference matters at the moment they are about to turn a machine off.
		"note": relayStateNote(relay.State),
	})
}

// relayStateNote says what a state actually does.
func relayStateNote(state string) string {
	switch state {
	case store.RelayDraining:
		return "new sessions will not be given this relay; sessions already using it keep " +
			"working, so it empties rather than dropping. GET /api/v1/relays says when it " +
			"has: drained becomes true once the relay itself reports no sessions."
	case store.RelayDisabled:
		return "agents are no longer told about this relay. Anything still using it loses " +
			"that path when it next reconnects."
	default:
		return "agents are told about this relay again."
	}
}

// tellEveryNetwork nudges every network on this deployment.
//
// For deployment-wide changes only. Relays are the one thing an agent is told about that is
// not a property of its network, so this is the one place a change has to reach all of them.
func (s *Server) tellEveryNetwork(r *http.Request) {
	networks, err := s.store.Queries().ListAllNetworks(r.Context())
	if err != nil {
		s.log.Error("could not tell every network about a relay change", "error", err,
			"consequence", "agents keep the relay list they have until something else changes")
		return
	}
	for _, network := range networks {
		s.tellNetwork(network.ID)
	}
}
