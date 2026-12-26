package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/meshpnet/meshp/internal/acl"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// "Cannot" and "never said" are different answers, and proto3 leaves a false out. If the
// stored form did too, a Mac saying it has no filter would read as a device nobody has heard
// from, which is the answer that is let through.
func TestSayingNoIsNotTheSameAsSayingNothing(t *testing.T) {
	encode := func(c *meshpv1.AgentCapabilities) []byte {
		t.Helper()
		blob, err := EncodeCapabilities(c)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	for _, tc := range []struct {
		name       string
		blob       []byte
		can, known bool
	}{
		{"says it can", encode(&meshpv1.AgentCapabilities{PacketFilter: true}), true, true},
		{"says it cannot", encode(&meshpv1.AgentCapabilities{Ipv6: true}), false, true},
		{"never said", encode(nil), false, false},
		{"edited by hand", []byte(`not json`), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if can, known := CanFilter(tc.blob); can != tc.can || known != tc.known {
				t.Errorf("CanFilter = %v, %v; want %v, %v", can, known, tc.can, tc.known)
			}
		})
	}
}

// says records what the device behind a membership last said it can do.
func (s seeded) says(t *testing.T, membership uuid.UUID, name string, canFilter bool) {
	t.Helper()
	blob, err := EncodeCapabilities(&meshpv1.AgentCapabilities{PacketFilter: canFilter})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(testContext(t), `UPDATE devices SET capabilities = $2, name = $3
		WHERE id = (SELECT device_id FROM device_network_memberships WHERE id = $1)`,
		membership, blob, name); err != nil {
		t.Fatal(err)
	}
}

// A policy is refused over exactly the devices that have said they cannot keep it, and a
// refusal publishes nothing: the version, the active policy and the audit trail are as they
// were.
func TestAPolicyIsRefusedOverTheDevicesThatCannotKeepIt(t *testing.T) {
	s, addDevice := seedNetwork(t)
	ctx := testContext(t)
	mac, linux := addDevice(), addDevice()
	addDevice() // has never said
	s.says(t, mac, "mac-laptop", false)
	s.says(t, linux, "linux-laptop", true)
	before := s.stateVersion(t)

	publish := func(doc acl.Document) error {
		_, err := s.PublishPolicy(ctx, PublishPolicyRequest{
			Actor: BootstrapActor(), NetworkID: s.netID, OrganizationID: &s.orgID, Document: doc,
		})
		return err
	}
	limits := acl.Document{Version: acl.Version, Rules: []acl.Rule{
		{Src: []acl.Selector{"tag:laptop"}, Dst: []acl.Selector{"tag:server"}},
	}}

	var refused *UnenforceableError
	if err := publish(limits); !errors.As(err, &refused) {
		t.Fatalf("published over a device that cannot keep it: %v", err)
	}
	if len(refused.Devices) != 1 || refused.Devices[0].MembershipID != mac || refused.Devices[0].DeviceName != "mac-laptop" {
		t.Errorf("refused over %+v, want only the Mac", refused.Devices)
	}
	if !strings.Contains(refused.Error(), "mac-laptop") {
		t.Errorf("the refusal does not name the device: %v", refused)
	}
	if _, err := s.ActivePolicy(ctx, s.netID); !errors.Is(err, ErrNoPolicy) || s.stateVersion(t) != before {
		t.Errorf("a refused policy left something behind: active=%v version %d to %d", err, before, s.stateVersion(t))
	}

	// The one change the refusal asks for.
	limits.Rules = append(limits.Rules, acl.Rule{Src: []acl.Selector{"*"}, Dst: []acl.Selector{"tag:laptop"}})
	if err := publish(limits); err != nil {
		t.Errorf("a policy the Mac keeps was refused: %v", err)
	}
}

// A network of two hundred laptops must not answer with two hundred names, and must not
// pretend there were ten.
func TestALongRefusalNamesSomeAndCountsTheRest(t *testing.T) {
	refusal := &UnenforceableError{}
	for i := range 13 {
		refusal.Devices = append(refusal.Devices, Unenforced{DeviceName: fmt.Sprintf("laptop-%02d", i)})
	}
	msg := refusal.Message()
	if !strings.Contains(msg, "laptop-09") || strings.Contains(msg, "laptop-10") || !strings.Contains(msg, "and 3 more") {
		t.Errorf("message = %q", msg)
	}
}
