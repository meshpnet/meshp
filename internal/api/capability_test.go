package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/enrollclient"
	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/sessionclient"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// A device that says it can or cannot filter, enrolled the way meshpd enrols it: through
// the shipping client, carrying the capabilities the shipping agent builds.
type capableDevice struct {
	name     string
	identity keys.Identity
	wg       keys.WireGuardPair
}

func newCapableDevice(t *testing.T, name string) capableDevice {
	t.Helper()
	id, wg := newDevice(t)
	return capableDevice{name: name, identity: id, wg: wg}
}

// join enrols with a token. caps nil is an agent older than ADR-0033, which says nothing.
func (h *harness) join(d capableDevice, token string, caps *meshpv1.AgentCapabilities) (enrollclient.JoinResult, error) {
	h.t.Helper()
	return enrollclient.New(h.server.URL, nil).Join(h.ctx, enrollclient.JoinRequest{
		Token: token, Identity: d.identity, WireGuard: d.wg,
		Name: d.name, Hostname: d.name, OS: "darwin", AgentVersion: "test",
		Capabilities: caps,
	})
}

// published sends a policy and reports the status and the error the API gave, if any.
func (h *harness) published(body string) (int, string, string) {
	h.t.Helper()
	resp := h.putPolicy(body)
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out.Error, out.Message
}

// The harness mints tokens tagged laptop, so the laptop is the device these policies are
// about. It is a source of the first rule and a destination of nothing, which is the case
// that looks harmless and is not: nothing may reach a laptop under this policy, and a
// laptop with no filter admits everything.
const (
	laptopReachesServers = `{"version":1,"rules":[
  {"src":["tag:laptop"],"dst":["tag:server"],"protocol":"tcp","ports":["22"]}
]}`
	laptopReachesServersAndIsOpen = `{"version":1,"rules":[
  {"src":["tag:laptop"],"dst":["tag:server"],"protocol":"tcp","ports":["22"]},
  {"src":["*"],"dst":["tag:laptop"]}
]}`
)

// Placement, the order where the policy was there first (#211 §1). Refused with an error
// naming the capability, refused before anything is consumed, and allowed again by the one
// change the error asks for.
func TestADeviceThatCannotFilterIsRefusedIntoANetworkWhosePolicyLimitsIt(t *testing.T) {
	h := newHarness(t)
	if status, code, msg := h.published(laptopReachesServers); status != http.StatusCreated {
		t.Fatalf("publishing into an empty network returned %d %s: %s", status, code, msg)
	}

	laptop := newCapableDevice(t, "mac-laptop")
	token := h.mintToken(1, time.Hour)
	_, err := h.join(laptop, token, sessionclient.Capabilities(false))

	var apiErr *enrollclient.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("a device that cannot filter was placed under a policy it cannot keep (err = %v)", err)
	}
	if apiErr.Status != http.StatusConflict || apiErr.Code != "packet_filter_required" {
		t.Errorf("got %d/%s, want 409/packet_filter_required", apiErr.Status, apiErr.Code)
	}
	if !strings.Contains(apiErr.Message, "packet_filter") {
		t.Errorf("the refusal does not name the capability: %q", apiErr.Message)
	}

	// Nothing landed: no membership, and the token's one use is still there.
	rows, err := h.store.Queries().ListMembershipsForNetwork(h.ctx, h.netID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("the refused device is in the network anyway: %+v", rows)
	}

	// The fix the error names, then the same token and the same device.
	if status, code, msg := h.published(laptopReachesServersAndIsOpen); status != http.StatusCreated {
		t.Fatalf("publishing the open rule returned %d %s: %s", status, code, msg)
	}
	if _, err := h.join(laptop, token, sessionclient.Capabilities(false)); err != nil {
		t.Fatalf("with every device admitted to it, the laptop was still refused: %v", err)
	}
}

// Refusing precisely: a device that can filter is placed under the same policy, and so is
// one that has never said — an older agent, most of which filter perfectly well.
func TestOnlyADeviceThatSaysItCannotFilterIsRefused(t *testing.T) {
	h := newHarness(t)
	if status, code, msg := h.published(laptopReachesServers); status != http.StatusCreated {
		t.Fatalf("publishing returned %d %s: %s", status, code, msg)
	}

	if _, err := h.join(newCapableDevice(t, "linux-laptop"), h.mintToken(1, time.Hour),
		sessionclient.Capabilities(true)); err != nil {
		t.Errorf("a device that can filter was refused: %v", err)
	}
	if _, err := h.join(newCapableDevice(t, "old-agent"), h.mintToken(1, time.Hour), nil); err != nil {
		t.Errorf("a device that never said was refused on a guess: %v", err)
	}
}

// Publishing, the order where the device was there first (#211 §2) — which refusing at
// enrolment alone leaves open. The refusal names the device, and nothing is published.
func TestPublishingIsRefusedOverADeviceThatCannotKeepIt(t *testing.T) {
	h := newHarness(t)
	if _, err := h.join(newCapableDevice(t, "mac-laptop"), h.mintToken(1, time.Hour),
		sessionclient.Capabilities(false)); err != nil {
		t.Fatalf("with no policy, the laptop was refused: %v", err)
	}
	if _, err := h.join(newCapableDevice(t, "old-agent"), h.mintToken(1, time.Hour), nil); err != nil {
		t.Fatal(err)
	}

	status, code, msg := h.published(laptopReachesServers)
	if status != http.StatusConflict || code != "packet_filter_required" {
		t.Fatalf("got %d/%s, want 409/packet_filter_required: %s", status, code, msg)
	}
	if !strings.Contains(msg, "mac-laptop") {
		t.Errorf("the refusal does not name the device somebody has to act on: %q", msg)
	}
	if strings.Contains(msg, "old-agent") {
		t.Errorf("a device that never said was named as unable: %q", msg)
	}

	resp := h.getPolicy()
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("the refused policy is in force anyway: GET /acl = %d", resp.StatusCode)
	}

	if status, code, msg := h.published(laptopReachesServersAndIsOpen); status != http.StatusCreated {
		t.Errorf("a policy admitting every device to the laptop was refused: %d %s: %s", status, code, msg)
	}
}

// overviewFaults is the part of the overview this is about.
type overviewFaults struct {
	FaultCount int `json:"fault_count"`
	Devices    []struct {
		MembershipID string  `json:"membership_id"`
		DeviceName   string  `json:"device_name"`
		Faults       []Fault `json:"faults"`
	} `json:"devices"`
}

func (h *harness) overviewFaults() overviewFaults {
	h.t.Helper()
	resp := h.get(h.netPath("/overview"))
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("the overview returned %d", resp.StatusCode)
	}
	var out overviewFaults
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// What neither refusal can catch reaches the operator (#211 §3): a device that could filter
// when it joined and the policy was published, and says on its next session that it cannot.
//
// Through a real agent's hello rather than an UPDATE, because that hello is the only thing
// that tells the control plane a device changed, and a report fed by a write nothing makes
// is the ADR-0018 shape this issue is about.
func TestTheOverviewReportsADeviceThatCannotKeepItsPolicy(t *testing.T) {
	h := newHarness(t)
	laptop := newCapableDevice(t, "laptop")
	joined, err := h.join(laptop, h.mintToken(1, time.Hour), sessionclient.Capabilities(true))
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.join(newCapableDevice(t, "other"), h.mintToken(1, time.Hour), sessionclient.Capabilities(true))
	if err != nil {
		t.Fatal(err)
	}
	if status, code, msg := h.published(laptopReachesServers); status != http.StatusCreated {
		t.Fatalf("publishing returned %d %s: %s", status, code, msg)
	}

	before := h.overviewFaults()
	for _, d := range before.Devices {
		for _, f := range d.Faults {
			if f.Code == "packet_filter_required" {
				t.Fatalf("%s is reported before it has said it cannot filter", d.DeviceName)
			}
		}
	}

	agentCtx, stop := context.WithCancel(h.ctx)
	defer stop()
	client := sessionclient.New(sessionclient.Options{
		ControlURL:   h.server.URL,
		Identity:     laptop.identity,
		MembershipID: joined.MembershipID,
		AgentVersion: "test",
		CanFilter:    false,
	})
	rec := newRecorder()
	go func() { _ = client.Run(agentCtx, rec) }()
	// The snapshot follows the hello, so once the agent holds its peer the hello has been
	// read and what it said has been recorded.
	rec.waitForPeers(t, 1, 10*time.Second)

	after := h.overviewFaults()
	var reported, bystander bool
	for _, d := range after.Devices {
		for _, f := range d.Faults {
			if f.Code != "packet_filter_required" {
				continue
			}
			switch d.MembershipID {
			case joined.MembershipID.String():
				reported = true
				if !strings.Contains(f.Message, "packet_filter") {
					t.Errorf("the fault does not name the capability: %q", f.Message)
				}
			case other.MembershipID.String():
				bystander = true
			}
		}
	}
	if !reported {
		t.Errorf("the laptop said it cannot filter and the overview does not say so: %+v", after.Devices)
	}
	if bystander {
		t.Error("a device that can filter was reported as unable")
	}
	// Counted where a roll-up counts (ADR-0023 §2), not only listed where a page lists.
	listed := 0
	for _, d := range after.Devices {
		listed += len(d.Faults)
	}
	if after.FaultCount != listed {
		t.Errorf("fault_count = %d, but the devices list %d faults", after.FaultCount, listed)
	}
}
