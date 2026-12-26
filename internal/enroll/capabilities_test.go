package enroll

import (
	"errors"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/acl"
	"github.com/meshpnet/meshp/internal/keys"
	"github.com/meshpnet/meshp/internal/sessionclient"
	"github.com/meshpnet/meshp/internal/store"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// joinSaying enrols the way join does, with the device saying what it can do. Nil says
// nothing, which is what every agent before ADR-0033 sent.
func (f *fixture) joinSaying(d device, token string, caps *meshpv1.AgentCapabilities) (RedeemResult, error) {
	f.t.Helper()
	wg, err := keys.NewWireGuardPair()
	if err != nil {
		return RedeemResult{}, err
	}
	resp, err := f.svc.IssueChallenge(f.ctx, ChallengeRequest{Token: token, IdentityPublicKey: d.identity.Public})
	if err != nil {
		return RedeemResult{}, err
	}
	challenge, err := ParseChallenge(resp.Challenge)
	if err != nil {
		return RedeemResult{}, err
	}
	return f.svc.Redeem(f.ctx, RedeemRequest{
		Token:              token,
		IdentityPublicKey:  d.identity.Public,
		Challenge:          challenge,
		Signature:          d.identity.Sign(challenge),
		WireGuardPublicKey: wg.Public.String(),
		Hostname:           "test-host",
		OS:                 "darwin",
		AgentVersion:       "0.0.1",
		Capabilities:       caps,
	})
}

// A device in a second network is the same device, and what it can do may have changed
// since the first. The placement has to be decided on what it says now — and when it says
// nothing, on what it said last, rather than on nothing.
func TestASecondNetworkIsDecidedOnWhatTheDeviceLastSaid(t *testing.T) {
	// Restricts what may reach a device with no tags, which is every device here.
	restricting, err := acl.Parse([]byte(`{"version":1,"rules":[
	  {"src":["tag:admin"],"dst":["tag:server"],"protocol":"tcp","ports":["22"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name          string
		first, second *meshpv1.AgentCapabilities
	}{
		// Upgraded away from a filter, or nftables removed, between the two joins.
		{"says now that it cannot", sessionclient.Capabilities(true), sessionclient.Capabilities(false)},
		// An older agent the second time, which says nothing: the earlier word stands.
		{"said before that it cannot", sessionclient.Capabilities(false), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			d := newDevice(t)

			first, _ := f.mintToken(1, time.Hour)
			if _, err := f.joinSaying(d, first.Plaintext, tc.first); err != nil {
				t.Fatalf("the first join, into a network with no policy, failed: %v", err)
			}

			other := f.secondNetwork("customer-b")
			if _, err := f.store.PublishPolicy(f.ctx, store.PublishPolicyRequest{
				NetworkID: other, Document: restricting, Actor: store.BootstrapActor(),
			}); err != nil {
				t.Fatalf("publishing into an empty network: %v", err)
			}

			_, err := f.joinSaying(d, f.tokenFor(other).Plaintext, tc.second)
			if !errors.Is(err, ErrPacketFilterRequired) {
				t.Fatalf("err = %v, want ErrPacketFilterRequired", err)
			}
		})
	}
}
