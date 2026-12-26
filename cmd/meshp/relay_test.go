package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/cliapi"
)

// fakeRelays is a control plane holding relays, recording what was asked of it and with
// which credential.
type fakeRelays struct {
	mu     sync.Mutex
	relays []relay
	puts   []string
	bearer []string
}

func (f *fakeRelays) serve(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.bearer = append(f.bearer, r.Header.Get("Authorization"))
		w.Header().Set("content-type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/relays":
			_ = json.NewEncoder(w).Encode(map[string]any{"relays": f.relays})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/relays/"):
			var body struct{ State string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			slug := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/relays/"), "/state")
			f.puts = append(f.puts, slug+"="+body.State)
			_ = json.NewEncoder(w).Encode(map[string]any{"relay": slug, "state": body.State, "note": "noted"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

// The stored credential is a person's token and the control plane refuses it here, so the
// credential sent must be the administrative token from the environment — and nothing at all
// is sent without one.
func TestARelayVerbActsWithTheAdministrativeTokenOnly(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fake := &fakeRelays{relays: []relay{{Slug: "lon1", State: "active"}}}
	url := fake.serve(t)

	t.Setenv("MESHP_ADMIN_TOKEN", "")
	err := cmdRelayDrain(context.Background(), []string{"lon1", "--control-url", url})
	if err == nil || !strings.Contains(err.Error(), "MESHP_ADMIN_TOKEN") {
		t.Fatalf("with no administrative token: %v", err)
	}
	if len(fake.bearer) != 0 {
		t.Fatalf("asked the control plane %d times with nothing to ask with", len(fake.bearer))
	}

	t.Setenv("MESHP_ADMIN_TOKEN", "the-deployment-secret")
	if err := cmdRelayDrain(context.Background(), []string{"lon1", "--control-url", url}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	for _, got := range fake.bearer {
		if got != "Bearer the-deployment-secret" {
			t.Errorf("sent %q", got)
		}
	}
	if strings.Join(fake.puts, " ") != "lon1=draining" {
		t.Errorf("puts = %v", fake.puts)
	}
}

// Every change of state is an audit event, so one that changes nothing is not sent.
func TestARelayAlreadyInThatStateIsLeftAlone(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("MESHP_ADMIN_TOKEN", "secret")
	fake := &fakeRelays{relays: []relay{{Slug: "lon1", State: "draining"}}}
	url := fake.serve(t)

	if err := cmdRelayDrain(context.Background(), []string{"lon1", "--control-url", url}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if len(fake.puts) != 0 {
		t.Errorf("a relay already draining was drained again: %v", fake.puts)
	}
	if err := cmdRelayEnable(context.Background(), []string{"LON1", "--control-url", url}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if strings.Join(fake.puts, " ") != "lon1=active" {
		t.Errorf("enabling sent %v", fake.puts)
	}
}

// Disabling is the one that drops paths, so a script with no terminal must say --yes.
func TestDisablingARelayIsConfirmed(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("MESHP_ADMIN_TOKEN", "secret")
	fake := &fakeRelays{relays: []relay{{Slug: "lon1", State: "active"}}}
	url := fake.serve(t)

	if err := cmdRelayDisable(context.Background(), []string{"lon1", "--control-url", url}); err == nil {
		t.Fatal("disabled with nobody to confirm it")
	}
	if len(fake.puts) != 0 {
		t.Fatalf("sent %v before it was confirmed", fake.puts)
	}
	if err := cmdRelayDisable(context.Background(), []string{"lon1", "--yes", "--control-url", url}); err != nil {
		t.Fatalf("disable --yes: %v", err)
	}
	if strings.Join(fake.puts, " ") != "lon1=disabled" {
		t.Errorf("puts = %v", fake.puts)
	}
}

func TestRelayControlURLPrefersWhatTheCommandSaid(t *testing.T) {
	if got, _ := relayControlURL("https://named", "https://signed-in"); got != "https://named" {
		t.Errorf("got %q, want the one named", got)
	}
	if got, _ := relayControlURL("", "https://signed-in"); got != "https://signed-in" {
		t.Errorf("got %q, want the one signed in to", got)
	}
	if _, err := relayControlURL("", ""); err == nil || !strings.Contains(err.Error(), "--control-url") {
		t.Errorf("with neither: %v", err)
	}
}

// A refused administrative token is almost always one from another deployment, and saying
// so is the difference between checking the variable and checking the network.
func TestARefusedAdministrativeTokenIsExplained(t *testing.T) {
	err := explainRefusal("https://control", &cliapi.Error{Status: http.StatusUnauthorized})
	if err == nil || !strings.Contains(err.Error(), "MESHP_ADMIN_TOKEN") {
		t.Errorf("a 401: %v", err)
	}
	other := &cliapi.Error{Status: http.StatusForbidden, Message: "this needs the administrative token"}
	if got := explainRefusal("https://control", other); !errors.Is(got, other) {
		t.Errorf("a different refusal was rewritten: %v", got)
	}
}

func TestFindRelayNamesTheOnesThereAre(t *testing.T) {
	relays := []relay{{Slug: "lon1"}, {Slug: "fra1"}}
	if got, err := findRelay(relays, "FRA1"); err != nil || got.Slug != "fra1" {
		t.Errorf("findRelay = %v, %v", got.Slug, err)
	}
	_, err := findRelay(relays, "nyc1")
	if err == nil || !strings.Contains(err.Error(), "lon1, fra1") {
		t.Errorf("want the relays there are named, got %v", err)
	}
	if _, err := findRelay(nil, "lon1"); err == nil || !strings.Contains(err.Error(), "MESHP_RELAYS") {
		t.Errorf("with none: %v", err)
	}
}

// Retiring a relay turns on one question, whether it can be switched off yet, so the answer is
// said in words. "Not known" must never read as "empty": that is the mistake that drops
// whoever is still on it.
func TestTheRelayListSaysWhetherADrainedRelayCanBeSwitchedOff(t *testing.T) {
	yes, no, none, three := true, false, 0, 3
	seen := time.Date(2026, 11, 2, 10, 4, 31, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		relay      relay
		want, omit string
	}{
		{"emptied", relay{Slug: "lon1", State: "draining", Health: "up", Sessions: &none, Drained: &yes, LastSeenAt: &seen},
			"safe to switch off", "still holds"},
		{"not yet", relay{Slug: "lon1", State: "draining", Health: "up", Sessions: &three, Drained: &no, LastSeenAt: &seen},
			"still holds 3 sessions", "safe to switch off"},
		{"cannot be heard", relay{Slug: "lon1", State: "draining", Health: "silent", LastSeenAt: &seen},
			"is not known", "safe to switch off"},
		// A control plane from before ADR-0036 sends none of these fields.
		{"an older control plane", relay{Slug: "lon1", State: "draining"},
			"is not known", "safe to switch off"},
		// In service and momentarily empty is not an invitation to switch it off.
		{"in service", relay{Slug: "lon1", State: "active", Health: "up", Sessions: &none, Drained: &no, LastSeenAt: &seen},
			"up", "switch off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			if err := writeRelays(&out, []relay{tc.relay}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, out.String())
			}
			if strings.Contains(out.String(), tc.omit) {
				t.Errorf("did not want %q in:\n%s", tc.omit, out.String())
			}
		})
	}
}

// A fault is the control plane's own sentence, and it goes with the relay it is about.
func TestTheRelayListRepeatsAFault(t *testing.T) {
	var r relay
	if err := json.Unmarshal([]byte(`{"relay":"lon1","state":"active","health":"silent","sessions":null,
		"drained":false,"faults":[{"code":"relay_silent","message":"has not answered the control plane for 2m0s"}]}`), &r); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := writeRelays(&out, []relay{r}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lon1 has not answered the control plane for 2m0s.") {
		t.Errorf("the fault is not shown:\n%s", out.String())
	}
}
