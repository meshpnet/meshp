package enrollclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/meshpnet/meshp/internal/keys"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// controlPlane answers the two enrolment routes the way a released build does, with or
// without the capabilities field. Its body decoding is the released one: unknown fields are
// refused, and the refusal is "request body: " and the decoder's own sentence, because that
// is the text a client has to recognise and nothing else would test it.
type controlPlane struct {
	knowsCapabilities bool
	// failWith, when set, is the refusal every redemption gets, whatever it carries.
	failWith string

	mu      sync.Mutex
	redeems []map[string]json.RawMessage
}

func (c *controlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/enroll/challenge":
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"challenge": base64.StdEncoding.EncodeToString([]byte("a-challenge")),
		})
	case "/api/v1/enroll":
		buf, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw := map[string]json.RawMessage{}
		_ = json.Unmarshal(buf, &raw)
		c.mu.Lock()
		c.redeems = append(c.redeems, raw)
		c.mu.Unlock()

		if c.failWith != "" {
			refuse(w, c.failWith)
			return
		}
		var released struct {
			Token              string `json:"token"`
			IdentityPublicKey  string `json:"identity_public_key"`
			Challenge          string `json:"challenge"`
			Signature          string `json:"signature"`
			WireGuardPublicKey string `json:"wireguard_public_key"`
			Name               string `json:"name,omitempty"`
			Hostname           string `json:"hostname,omitempty"`
			OS                 string `json:"os,omitempty"`
			OSVersion          string `json:"os_version,omitempty"`
			AgentVersion       string `json:"agent_version,omitempty"`
		}
		var current struct {
			Token              string          `json:"token"`
			IdentityPublicKey  string          `json:"identity_public_key"`
			Challenge          string          `json:"challenge"`
			Signature          string          `json:"signature"`
			WireGuardPublicKey string          `json:"wireguard_public_key"`
			Name               string          `json:"name,omitempty"`
			Hostname           string          `json:"hostname,omitempty"`
			OS                 string          `json:"os,omitempty"`
			OSVersion          string          `json:"os_version,omitempty"`
			AgentVersion       string          `json:"agent_version,omitempty"`
			Capabilities       json.RawMessage `json:"capabilities,omitempty"`
		}
		var target any = &released
		if c.knowsCapabilities {
			target = &current
		}
		strict := json.NewDecoder(strings.NewReader(string(buf)))
		strict.DisallowUnknownFields()
		if err := strict.Decode(target); err != nil {
			refuse(w, fmt.Errorf("request body: %w", err).Error())
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"interface_name": "meshp0"})
	default:
		http.NotFound(w, r)
	}
}

// seen is every redemption so far, read under the lock the handler wrote it under.
func (c *controlPlane) seen() []map[string]json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]json.RawMessage(nil), c.redeems...)
}

func refuse(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_request", "message": message})
}

func joinAgainst(t *testing.T, cp *controlPlane, caps *meshpv1.AgentCapabilities) (JoinResult, error) {
	t.Helper()
	srv := httptest.NewServer(cp)
	t.Cleanup(srv.Close)
	id, err := keys.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	wg, err := keys.NewWireGuardPair()
	if err != nil {
		t.Fatal(err)
	}
	return New(srv.URL, nil).Join(context.Background(), JoinRequest{
		Token: "a-token", Identity: id, WireGuard: wg, Name: "laptop", Capabilities: caps,
	})
}

// What the control plane is told is what the device said, false included. proto3 leaves a
// false out, and a packet_filter the control plane never receives reads as a device that
// said nothing — which it does not refuse.
func TestAFalseCapabilityIsSentRatherThanLeftOut(t *testing.T) {
	cp := &controlPlane{knowsCapabilities: true}
	if _, err := joinAgainst(t, cp, &meshpv1.AgentCapabilities{Ipv6: true, PacketFilter: false}); err != nil {
		t.Fatal(err)
	}
	redeems := cp.seen()
	if len(redeems) != 1 {
		t.Fatalf("%d redemptions, want 1", len(redeems))
	}
	var sent map[string]any
	if err := json.Unmarshal(redeems[0]["capabilities"], &sent); err != nil {
		t.Fatalf("no capabilities object was sent: %v", err)
	}
	if v, ok := sent["packet_filter"]; !ok || v != false {
		t.Errorf("packet_filter = %v (present %v), want an explicit false", v, ok)
	}
}

// An agent from this release enrolling into a control plane from before it. The released
// control plane refuses the field, by design; the agent asks again without it, because
// "upgrade the control plane first" is advice, not a requirement (docs/self-hosting.md).
func TestAnOlderControlPlaneIsAskedAgainWithoutTheField(t *testing.T) {
	cp := &controlPlane{knowsCapabilities: false}
	if _, err := joinAgainst(t, cp, &meshpv1.AgentCapabilities{PacketFilter: true}); err != nil {
		t.Fatalf("enrolling into an older control plane failed: %v", err)
	}
	redeems := cp.seen()
	if len(redeems) != 2 {
		t.Fatalf("%d redemptions, want 2: one refused, one without the field", len(redeems))
	}
	if _, sent := redeems[1]["capabilities"]; sent {
		t.Error("the second attempt sent the field the first was refused for")
	}
}

// Narrowly: any other refusal reaches the person enrolling as it was given, rather than being
// retried into a different error.
func TestOnlyThatRefusalIsRetried(t *testing.T) {
	cp := &controlPlane{knowsCapabilities: true, failWith: "identity_public_key must be standard base64"}
	_, err := joinAgainst(t, cp, &meshpv1.AgentCapabilities{PacketFilter: true})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !strings.Contains(apiErr.Message, "base64") {
		t.Fatalf("err = %v, want the control plane's own refusal", err)
	}
	if n := len(cp.seen()); n != 1 {
		t.Errorf("%d redemptions, want 1: a refusal for another reason was retried", n)
	}
}
