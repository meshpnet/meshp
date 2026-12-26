package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/google/uuid"

	dbgen "github.com/meshpnet/meshp/internal/store/gen"
)

// Relay states. A relay is one of exactly these, and the check constraint agrees.
const (
	// RelayActive is a relay agents are told about.
	RelayActive = "active"

	// RelayDraining is a relay that stays reachable and stops being handed out.
	//
	// The state this whole table exists for. New agents are not told about it, so nothing
	// new arrives; sessions already using it keep working, because the relay is still
	// running and the agents holding it have not been asked to move. What that buys an
	// operator is a relay that empties rather than one that drops everybody at once.
	//
	// Knowing that it has emptied comes from the relay itself: the control plane asks each
	// relay how many sessions it holds (ADR-0036), and the relays listing says a draining
	// relay is drained only once a current answer says none.
	RelayDraining = "draining"

	// RelayDisabled is a relay agents are not told about and which is not expected back.
	RelayDisabled = "disabled"
)

// ErrNoSuchRelay means no relay by that name.
var ErrNoSuchRelay = errors.New("store: no such relay")

// ErrBadRelayState means a state this table does not allow.
var ErrBadRelayState = errors.New("store: a relay is active, draining or disabled")

// Relay is one relay this deployment offers.
//
// Deliberately without Region or PublicKey. Both are columns the first migration
// anticipated and nothing reads: the trust between control plane and relay runs the other
// way (the control plane signs, the relay verifies — ADR-0016), and no code chooses a relay
// by region. Surfacing them here would offer a structure nothing honours, which is the
// thing #128 warned against when it said not to add API surface for capabilities nobody has.
type Relay struct {
	ID        uuid.UUID
	Slug      string
	Endpoints []string
	State     string
	CreatedAt time.Time

	// LastSeenAt is when a control-plane replica last asked this relay how it was and was
	// answered (ADR-0036). Nil for a relay that has never answered — one older than the
	// question, or one no replica has been able to reach — which a caller must render as
	// unknown rather than as down: the control plane cannot tell those apart.
	LastSeenAt *time.Time

	// Sessions is how many sessions the relay said it held, at LastSeenAt and only then.
	// Nil whenever LastSeenAt is. A count is meaningful only beside its time: whether it is
	// still current is the reader's question, answered against its own clock.
	Sessions *int
}

// relayFromRow is the one place a row becomes a Relay, so the fields a query returns cannot
// be copied into some callers and forgotten in others.
func relayFromRow(id uuid.UUID, slug string, endpoints []string, state string,
	createdAt time.Time, lastSeenAt *time.Time, sessions *int32) Relay {
	out := Relay{
		ID: id, Slug: slug, Endpoints: endpoints, State: state,
		CreatedAt: createdAt, LastSeenAt: lastSeenAt,
	}
	if sessions != nil && lastSeenAt != nil {
		n := int(*sessions)
		out.Sessions = &n
	}
	return out
}

// SyncRelaysFromConfig makes the table match MESHP_RELAYS.
//
// Called at startup. Configuration remains the source of truth for which relays exist and
// where they are; what the table adds is a state that survives being changed at runtime —
// so endpoints are refreshed on every boot and state deliberately is not, because a restart
// silently undoing a drain is the failure this is meant to remove.
//
// A relay dropped from configuration is removed rather than left behind. Otherwise it
// lingers as a row an operator can put back into service, pointing at a relay that is no
// longer part of this deployment.
func (s *Store) SyncRelaysFromConfig(ctx context.Context, relays map[string][]string) error {
	slugs := make([]string, 0, len(relays))
	for slug, endpoints := range relays {
		if _, err := s.Queries().UpsertRelayFromConfig(ctx, dbgen.UpsertRelayFromConfigParams{
			Slug: slug, Endpoints: endpoints,
		}); err != nil {
			return fmt.Errorf("store: recording relay %q: %w", slug, err)
		}
		slugs = append(slugs, slug)
	}
	if _, err := s.Queries().DeleteRelaysNotIn(ctx, slugs); err != nil {
		return fmt.Errorf("store: removing relays no longer configured: %w", err)
	}
	return nil
}

// ActiveRelays is what agents should be told about.
//
// Read on every state build, beside the DNS records. A relay list changes when an operator
// changes it, which is rare, and caching it would mean a drain taking effect at a time
// nobody could predict — the cost of the query is a few rows on an indexed column.
func (s *Store) ActiveRelays(ctx context.Context) ([]Relay, error) {
	rows, err := s.Queries().ListActiveRelays(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: reading the active relays: %w", err)
	}
	out := make([]Relay, 0, len(rows))
	for _, row := range rows {
		out = append(out, relayFromRow(row.ID, row.Slug, row.Endpoints, row.State,
			row.CreatedAt, row.LastSeenAt, row.Sessions))
	}
	return out, nil
}

// ListRelays is every relay, whatever its state — which is what an operator needs, because
// "did that drain take" is the question the list is opened to answer.
func (s *Store) ListRelays(ctx context.Context) ([]Relay, error) {
	rows, err := s.Queries().ListRelays(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: listing relays: %w", err)
	}
	out := make([]Relay, 0, len(rows))
	for _, row := range rows {
		out = append(out, relayFromRow(row.ID, row.Slug, row.Endpoints, row.State,
			row.CreatedAt, row.LastSeenAt, row.Sessions))
	}
	return out, nil
}

// SetRelayStateRequest takes a relay out of service, or puts it back.
type SetRelayStateRequest struct {
	Slug  string
	State string

	Actor    Actor
	SourceIP *netip.Addr
}

// SetRelayState changes whether a relay is handed out, and records who changed it.
//
// Audited because it is an operator deciding that traffic should stop arriving somewhere,
// which is exactly the kind of decision somebody asks about afterwards — and because a relay
// going quiet has several possible causes, only one of which is that a person meant it.
func (s *Store) SetRelayState(ctx context.Context, req SetRelayStateRequest) (Relay, error) {
	switch req.State {
	case RelayActive, RelayDraining, RelayDisabled:
	default:
		return Relay{}, fmt.Errorf("%w: %q", ErrBadRelayState, req.State)
	}

	var out Relay
	err := s.InTx(ctx, func(q *dbgen.Queries) error {
		row, err := q.SetRelayState(ctx, dbgen.SetRelayStateParams{
			Slug: req.Slug, State: req.State,
		})
		if IsNotFound(err) {
			return fmt.Errorf("%w: %q", ErrNoSuchRelay, req.Slug)
		}
		if err != nil {
			return fmt.Errorf("store: setting the state of relay %q: %w", req.Slug, err)
		}

		metadata, _ := json.Marshal(map[string]any{"relay": row.Slug, "state": row.State})
		relayID := row.ID
		if err := WriteAudit(ctx, q, req.Actor, dbgen.CreateAuditEventParams{
			// No organisation and no network: a relay belongs to the deployment, and
			// naming one tenant would put a deployment-wide act in one customer's trail
			// and nobody else's.
			Action:       "relay.state_changed",
			ResourceKind: "relay",
			ResourceID:   &relayID,
			SourceIp:     req.SourceIP,
			Metadata:     metadata,
		}); err != nil {
			return err
		}

		out = relayFromRow(row.ID, row.Slug, row.Endpoints, row.State,
			row.CreatedAt, row.LastSeenAt, row.Sessions)
		return nil
	})
	return out, err
}

// RecordRelaySeen notes that a relay answered a status request at seenAt, holding this many
// sessions (ADR-0036).
//
// The time is the caller's observation rather than the database's now(), because it is when
// the answer arrived that the count was true, not when this write happened to land. Only a
// newer observation replaces an older one, so replicas asking the same relay cannot put a
// stale count back over a current one; whether this one won is reported, and losing is
// normal. The exception is a record too far in the future to be an answer that merely
// arrived first, which any replica may replace.
func (s *Store) RecordRelaySeen(ctx context.Context, slug string, seenAt time.Time, sessions int) (bool, error) {
	if sessions < 0 {
		return false, fmt.Errorf("store: relay %q reported %d sessions", slug, sessions)
	}
	if sessions > math.MaxInt32 {
		sessions = math.MaxInt32
	}
	n, err := s.Queries().RecordRelaySeen(ctx, dbgen.RecordRelaySeenParams{
		Slug: slug, SeenAt: seenAt, Sessions: int32(sessions),
	})
	if err != nil {
		return false, fmt.Errorf("store: recording that relay %q answered: %w", slug, err)
	}
	return n > 0, nil
}
