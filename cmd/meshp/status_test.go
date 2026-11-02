package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/meshpnet/meshp/internal/agentapi"
)

// daemon stands in for meshpd: the real socket server, answering with a fixed status.
type daemon struct{ status agentapi.Status }

func (d daemon) Status(context.Context) (agentapi.Status, error) { return d.status, nil }

func (d daemon) Join(context.Context, agentapi.JoinRequest) (agentapi.JoinResponse, error) {
	return agentapi.JoinResponse{}, nil
}

func (d daemon) SetRunning(context.Context, bool) (agentapi.Status, error) { return d.status, nil }

func (d daemon) SetControlURL(context.Context, agentapi.SetControlURLRequest) (agentapi.SetControlURLResponse, error) {
	return agentapi.SetControlURLResponse{}, nil
}

// socketDir is somewhere to put a socket.
//
// Short on purpose: a unix socket path has a limit near a hundred bytes, and a temporary
// directory under a long root exceeds it with an error that names nothing.
func socketDir(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "mp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serveDaemon starts a fake meshpd and returns its socket.
func serveDaemon(t *testing.T, status agentapi.Status) string {
	t.Helper()
	socket := filepath.Join(socketDir(t), "d.sock")

	srv := agentapi.NewServer(daemon{status}, agentapi.ServerConfig{SocketPath: socket})
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return socket
}

// everything is a status with every field set, so a field dropped or renamed on the way out
// has something to be noticed by.
func everything() agentapi.Status {
	at := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	return agentapi.Status{
		Version:           "v1.2.3",
		StartedAt:         at,
		Paused:            true,
		Enrolled:          true,
		IdentityPublicKey: "aWRlbnRpdHk=",
		Resolver:          "127.0.0.1:5353",
		ResolverSuffixes:  []string{"hq.meshp.internal"},
		Memberships: []agentapi.MembershipStatus{{
			MembershipID:        uuid.MustParse("11111111-1111-1111-1111-111111111111"),
			NetworkID:           uuid.MustParse("22222222-2222-2222-2222-222222222222"),
			DeviceID:            uuid.MustParse("33333333-3333-3333-3333-333333333333"),
			ControlURL:          "https://control.example.com/?a=1&b=2",
			InterfaceName:       "meshp0",
			AddressV4:           "100.90.0.7",
			AddressV6:           "fd7c::7",
			WireGuardPublicKey:  "d2c=",
			Connected:           true,
			ConnectedSince:      at,
			AppliedStateVersion: 42,
			LastError:           "it went wrong once",
			JoinedAt:            at,
			TunnelUp:            true,
			ListenPort:          51820,
			TunnelKind:          "kernel",
			Relay: &agentapi.RelayStatus{
				RelayID:          "relay1",
				Endpoints:        []string{"relay.example.com:443"},
				Connected:        true,
				ConnectedSince:   at,
				Endpoint:         "relay.example.com:443",
				Reflexive:        "203.0.113.4:1234",
				HasToken:         true,
				TokenExpiresAt:   at.Add(time.Hour),
				PeersRelayed:     3,
				PacketsRelayed:   10,
				PacketsDelivered: 9,
				Dropped:          1,
			},
		}},
	}
}

// decoded is JSON as a value, so two encodings can be compared for what they say rather than
// for how they were spaced.
func decoded(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, raw)
	}
	return v
}

// #62. `meshp status --json | jq .` works, and what it prints is agentapi.Status as meshpd
// sent it: no envelope, nothing added, nothing renamed, nothing left out.
//
// Run as a process, because stdout and the exit code are what a script gets.
func TestStatusJSONIsWhatMeshpdSent(t *testing.T) {
	want := everything()
	socket := serveDaemon(t, want)

	stdout, stderr, code := runMeshp(t, "status", "--json", "--socket", socket)
	if code != 0 {
		t.Fatalf("exited %d\n%s", code, stderr)
	}
	if !json.Valid([]byte(stdout)) {
		t.Fatalf("stdout is not one JSON value:\n%s", stdout)
	}

	expected, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got := decoded(t, []byte(stdout)); !reflect.DeepEqual(got, decoded(t, expected)) {
		t.Errorf("printed something other than the daemon's status\n got: %s\nwant: %s", stdout, expected)
	}
	// Read as it was typed rather than as &, which is valid JSON and unreadable.
	if !strings.Contains(stdout, `"https://control.example.com/?a=1&b=2"`) {
		t.Errorf("the control URL was escaped:\n%s", stdout)
	}
}

// The other half of #62: without the flag, nothing changes.
func TestStatusWithoutJSONIsTheLayoutItWas(t *testing.T) {
	socket := serveDaemon(t, agentapi.Status{Version: "v1"})

	out := captureStdout(t, func() {
		if err := cmdStatus(context.Background(), []string{"--socket", socket}); err != nil {
			t.Errorf("status: %v", err)
		}
	})
	want := "not enrolled\n" +
		"  run 'meshp join <token>' to join a network\n" +
		"  resolver  not running; names will not resolve, addresses still work\n"
	if out != want {
		t.Errorf("the default output changed\n got:\n%s\nwant:\n%s", out, want)
	}
}

// A script that cannot reach meshpd gets an exit code and an empty stdout, not half a document
// or a sentence where JSON was expected.
func TestStatusJSONWithNoDaemonPrintsNothingToStdout(t *testing.T) {
	missing := filepath.Join(socketDir(t), "absent.sock")

	stdout, stderr, code := runMeshp(t, "status", "--json", "--socket", missing)
	if code == 0 {
		t.Error("exited zero with no daemon to ask")
	}
	if stdout != "" {
		t.Errorf("printed to stdout with nothing to report:\n%s", stdout)
	}
	if !strings.Contains(stderr, "meshpd is not running") {
		t.Errorf("stderr does not say why:\n%s", stderr)
	}
}
