package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/meshpnet/meshp/internal/acl"
	dbgen "github.com/meshpnet/meshp/internal/store/gen"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// EncodeCapabilities renders what a device says it can do, as devices.capabilities holds it.
//
// The protocol's own field names, every field present. Present matters more than it looks:
// proto3 leaves a false boolean out, and a stored blob with no packet_filter key is how a
// device that has never said reads — so writing `false` by omission would turn "this host
// cannot filter" into "nobody knows", which is the permissive reading (ADR-0033).
//
// Derived from the message rather than from a struct kept beside it, so a field added to
// AgentCapabilities is stored the day it is added rather than the day somebody remembers
// this function (ADR-0018).
func EncodeCapabilities(c *meshpv1.AgentCapabilities) ([]byte, error) {
	if c == nil {
		return []byte("{}"), nil
	}
	out, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("store: encoding capabilities: %w", err)
	}
	return out, nil
}

// storedCapabilities is the part of devices.capabilities anything reads.
//
// One field, because one field is consulted. The blob carries every claim a device makes,
// and the rest are stored for when something needs them — reading them now would be the
// mechanism-nothing-reaches shape in reverse, a reader with no decision behind it.
type storedCapabilities struct {
	PacketFilter *bool `json:"packet_filter"`
}

// CanFilter reads whether a device has said it can enforce a packet filter.
//
// known is false for a device that has never said: one enrolled by an agent older than the
// field, that has not opened a session since. Not a guess in either direction — the callers
// decide what an unknown answer costs, and every one of them declines to refuse on it.
//
// A blob that does not parse is treated as one that says nothing. It is written only by
// EncodeCapabilities, so this is a column somebody edited by hand, and refusing to enrol a
// device over it would be the wrong place to find out.
func CanFilter(blob []byte) (can, known bool) {
	var c storedCapabilities
	if err := json.Unmarshal(blob, &c); err != nil || c.PacketFilter == nil {
		return false, false
	}
	return *c.PacketFilter, true
}

// Unenforced is a device whose network's policy asks it to refuse traffic, and which has
// said it cannot enforce a packet filter.
type Unenforced struct {
	MembershipID uuid.UUID
	DeviceName   string
}

// errPolicyUnusable marks a stored policy this build cannot read, so a caller that can do
// without the answer — the overview — can tell it from the database failing.
var errPolicyUnusable = errors.New("store: the stored policy is unusable")

// UnenforcedIn returns the devices in a network whose policy cannot be kept: each has said
// it has no packet filter, and the policy in force limits what may reach it (ADR-0033).
//
// One rule with three callers, and the point of it being one: enrolment refuses a device
// that would land in this list, publishing refuses a policy that would put one here, and the
// overview reports whatever is here anyway. Each evaluates it inside its own transaction
// against what that transaction is about to commit, so a refusal and a report can never
// disagree about what counts.
//
// Read through q rather than the pool, so a caller that has just written — a membership, a
// policy — is answered about what it wrote. No policy is no gap: a network nobody has
// written a policy for asks nobody to refuse anything.
//
// A device that has never said what it can do is not listed. Refusing it would refuse every
// device enrolled by an older agent, most of which filter perfectly well; it is reported
// once it says.
func UnenforcedIn(ctx context.Context, q *dbgen.Queries, networkID uuid.UUID) ([]Unenforced, error) {
	row, err := q.GetActivePolicy(ctx, networkID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: loading the active policy: %w", err)
	}
	doc, err := acl.Parse(row.Document)
	if err != nil {
		return nil, fmt.Errorf("%w: network %s: %w", errPolicyUnusable, networkID, err)
	}

	rows, err := q.ListPolicyDevices(ctx, networkID)
	if err != nil {
		return nil, fmt.Errorf("store: listing devices for policy: %w", err)
	}
	var out []Unenforced
	for _, r := range rows {
		if can, known := CanFilter(r.Capabilities); can || !known {
			continue
		}
		device, ok := policyDevice(r)
		if !ok {
			// No address: nothing can reach it, so there is nothing to refuse.
			continue
		}
		if doc.AdmitsEveryDeviceTo(device) {
			continue
		}
		out = append(out, Unenforced{MembershipID: r.MembershipID, DeviceName: r.DeviceName})
	}
	return out, nil
}

// UnenforceableError is a policy refused because it would ask devices to enforce what they
// have said they cannot.
//
// A type rather than an InvalidError because it is a conflict with what is in the network,
// not a mistake in the document — the same document is fine in a network without these
// devices — and because the caller needs the devices as well as the sentence.
type UnenforceableError struct {
	Devices []Unenforced
}

func (e *UnenforceableError) Error() string { return "store: " + e.Message() }

// Message is the refusal, written for the administrator who sent the policy.
//
// It names the devices — the thing they have to act on — and both ways out. Capped, because
// a network with two hundred laptops in it would otherwise answer with a paragraph nobody
// reads; the count says how many were left out.
func (e *UnenforceableError) Message() string {
	const shown = 10
	names := make([]string, 0, shown)
	for i, d := range e.Devices {
		if i == shown {
			break
		}
		names = append(names, d.DeviceName)
	}
	list := strings.Join(names, ", ")
	if extra := len(e.Devices) - len(names); extra > 0 {
		list += fmt.Sprintf(" and %d more", extra)
	}
	give, move := "give it", "move it"
	if len(e.Devices) > 1 {
		give, move = "give each", "move them"
	}
	return fmt.Sprintf("this policy limits what may reach %s, which cannot enforce a packet filter "+
		"(packet_filter: false), so nothing would enforce it there; %s a rule from \"*\" "+
		"on every protocol and port, or %s to another network", list, give, move)
}

// policyDevice turns one row of ListPolicyDevices into what the compiler needs, or reports
// that the member holds no address and so cannot be a source or a destination.
func policyDevice(row dbgen.ListPolicyDevicesRow) (acl.Device, bool) {
	device := acl.Device{Key: row.WireguardPublicKey, Tags: row.Tags}
	for _, addr := range []*netip.Addr{row.AddressV4, row.AddressV6} {
		if addr == nil {
			continue
		}
		unmapped := addr.Unmap()
		device.Addresses = append(device.Addresses, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}
	return device, len(device.Addresses) > 0
}
