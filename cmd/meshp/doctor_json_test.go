package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/meshpnet/meshp/internal/agentapi"
)

// stableNames are the fields `meshp doctor --json` prints. People alert on these (#68), so
// this list is the interface written down: a test that fails when one is renamed is the
// point, and changing this list is changing somebody's alert.
var stableNames = []string{
	"blocking", "default_route", "diagnosis", "enrolled",
	"interfaces_up", "live_sessions", "meshpd_running",
}

// everyMachine is every combination of what doctor can find, which is few enough to try all.
func everyMachine() []Findings {
	var all []Findings
	for _, blocking := range []bool{false, true} {
		for _, route := range []bool{false, true} {
			for _, running := range []bool{false, true} {
				for _, enrolled := range []bool{false, true} {
					for _, sessions := range []int{0, 1} {
						for _, up := range []int{0, 1} {
							all = append(all, Findings{
								Blocking: blocking, DefaultRoute: route, MeshpdRunning: running,
								Enrolled: enrolled, LiveSessions: sessions, InterfacesUp: up,
							})
						}
					}
				}
			}
		}
	}
	return all
}

func findingsJSON(t *testing.T, f Findings) map[string]any {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = printFindingsJSON(f) })
	if err != nil {
		t.Fatalf("printing: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, out)
	}
	return got
}

func keys(m map[string]any) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// The object, field by field. A name changing here is an alert going quiet somewhere.
func TestDoctorJSONIsAStableObject(t *testing.T) {
	got := findingsJSON(t, Findings{
		Blocking: true, MeshpdRunning: true, Enrolled: true, LiveSessions: 2, InterfacesUp: 1,
	})
	if names := keys(got); !reflect.DeepEqual(names, stableNames) {
		t.Fatalf("fields are %v, want %v", names, stableNames)
	}
	want := map[string]any{
		"diagnosis": "full_tunnel", "blocking": true, "default_route": false,
		"meshpd_running": true, "enrolled": true, "live_sessions": 2.0, "interfaces_up": 1.0,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

// The diagnosis is never left empty, whatever was found, and is always one the help lists.
// A script matching on it should never meet a word nobody told it about.
func TestEveryDiagnosisIsReachableAndDocumented(t *testing.T) {
	documented := map[Diagnosis]bool{}
	for _, d := range diagnoses {
		if documented[d.is] {
			t.Errorf("%q is listed twice", d.is)
		}
		documented[d.is] = true
	}

	help := captureStdout(t, func() {
		_ = dispatch(context.Background(), []string{"doctor", "--help"})
	})

	reached := map[Diagnosis]bool{}
	for _, f := range everyMachine() {
		got := Diagnosis(fmt.Sprint(findingsJSON(t, f)["diagnosis"]))
		if !documented[got] {
			t.Errorf("%+v is diagnosed %q, which the help does not list", f, got)
		}
		reached[got] = true
	}
	for d := range documented {
		if !reached[d] {
			t.Errorf("%q is documented and nothing produces it", d)
		}
		if !strings.Contains(help, "  "+string(d)+" ") {
			t.Errorf("'meshp doctor --help' does not list %q:\n%s", d, help)
		}
	}
}

// The word a script reads and the prose a person reads describe the same machine, in every
// case. If they could disagree, a fleet would page on one thing while the laptop's owner was
// told another.
func TestTheDiagnosisAndTheProseDescribeTheSameMachine(t *testing.T) {
	opens := map[Diagnosis]string{
		Stranded:       "This machine is refusing network traffic, and meshpd is not running.",
		FullTunnelDown: "This machine is sending everything through its tunnel.",
		FullTunnel:     "This machine is sending everything through its tunnel.",
		NotRunning:     "meshpd is not running, and it is not blocking anything.",
		NotEnrolled:    "meshpd is running and this device has not joined a network.",
		Idle:           "Nothing here is interfering with this machine's networking.",
	}
	for _, f := range everyMachine() {
		d := f.diagnose()
		prose := capture(t, f)
		if first, _, _ := strings.Cut(prose, "\n"); first != opens[d] {
			t.Errorf("%+v is diagnosed %q and the prose opens %q", f, d, first)
		}
		if noTunnel := strings.Contains(prose, "No tunnel is up"); noTunnel != (d == FullTunnelDown) {
			t.Errorf("%+v is diagnosed %q and the prose says no tunnel is up: %v", f, d, noTunnel)
		}
	}
}

// --json changes what is printed, not how doctor exits: non-zero for a stranded machine and
// nothing else, as before (#68).
func TestJSONAndProseExitTheSameWay(t *testing.T) {
	for _, f := range everyMachine() {
		for _, asJSON := range []bool{false, true} {
			var err error
			out := captureStdout(t, func() { err = tell(f, "/run/meshp/meshpd.sock", asJSON) })
			if got := errors.Is(err, errStranded); got != f.strandedEgress() {
				t.Errorf("%+v, json %v: fails %v, want %v", f, asJSON, got, f.strandedEgress())
			}
			if asJSON && !json.Valid([]byte(out)) {
				t.Errorf("%+v: --json printed something that is not JSON:\n%s", f, out)
			}
			if !asJSON && json.Valid([]byte(out)) {
				t.Errorf("%+v: the prose came out as JSON", f)
			}
		}
	}
}

// From the command line, against a meshpd: what a fleet's check actually runs.
//
// What the kernel holds is this machine's business and is not stubbed, so the diagnosis is
// only required to be one that is documented and to agree with the exit status.
func TestDoctorJSONFromTheCommandLine(t *testing.T) {
	socket := serveDaemon(t, agentapi.Status{
		Version:  "v1",
		Enrolled: true,
		// Two sessions and one tunnel, so neither count can be taken for the other: a session
		// says configuration is arriving, and nothing about whether traffic flows.
		Memberships: []agentapi.MembershipStatus{
			{Connected: true, TunnelUp: true},
			{Connected: true, TunnelUp: false},
			{Connected: false, TunnelUp: false},
		},
	})

	stdout, stderr, code := runMeshp(t, "doctor", "--json", "--socket", socket)
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s\nstderr: %s", err, stdout, stderr)
	}
	if names := keys(got); !reflect.DeepEqual(names, stableNames) {
		t.Errorf("fields are %v, want %v", names, stableNames)
	}
	for name, want := range map[string]any{
		"meshpd_running": true, "enrolled": true, "live_sessions": 2.0, "interfaces_up": 1.0,
	} {
		if got[name] != want {
			t.Errorf("%s is %v, want %v", name, got[name], want)
		}
	}
	stranded := got["diagnosis"] == string(Stranded)
	if (code != 0) != stranded {
		t.Errorf("diagnosed %v and exited %d", got["diagnosis"], code)
	}
	if !stranded && stderr != "" {
		t.Errorf("wrote to stderr with nothing wrong:\n%s", stderr)
	}
}
