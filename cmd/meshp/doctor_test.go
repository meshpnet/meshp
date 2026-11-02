package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/meshpnet/meshp/internal/egresslock"
	"github.com/meshpnet/meshp/internal/wglink"
)

// capture runs report and returns what a person would see.
func capture(t *testing.T, f Findings) string {
	t.Helper()
	original := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	report(f, "/run/meshp/meshpd.sock")
	_ = w.Close()
	os.Stdout = original

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("reading: %v", err)
	}
	return buf.String()
}

// The case this command exists for, and the one ADR-0011 predicts the support ticket about.
// Whoever is reading this is at a console on a machine that cannot reach anything, so the
// exact commands have to be on the screen — they cannot look them up.
func TestAStrandedMachineIsToldHowToFixItByHand(t *testing.T) {
	out := capture(t, Findings{Blocking: true, DefaultRoute: true})

	if !strings.Contains(out, startMeshpdCommand()) {
		t.Errorf("missing %q\n  needed because: it is the thing to try first, which fixes "+
			"it without root surgery\n\n%s", startMeshpdCommand(), out)
	}

	// The firewall half, asked of the platform that would have installed it. This used to
	// assert the nftables command as a literal and passed on macOS only because macOS had no
	// lock to print — the moment it grew one, the literal would have been a test asserting
	// that a Mac is told to run `nft`.
	lock := egresslock.Undo()
	if len(lock) == 0 {
		t.Fatal("this platform can refuse egress and offers no way to undo it by hand")
	}
	for _, command := range lock {
		if !strings.Contains(out, command) {
			t.Errorf("missing %q\n  needed because: it is the exact command, and there is "+
				"no way to search for it\n\n%s", command, out)
		}
	}

	// The routing half, which the firewall command does not undo — asked of the platform
	// that would have installed it rather than written out here. This used to assert the
	// Linux commands and passed only because CI ran it on Linux; a second implementation of
	// the claim made that a test whose result depended on where it ran.
	undo := wglink.EgressUndo()
	if len(undo) == 0 {
		t.Fatal("this platform can claim a default route and offers no way to undo one by hand")
	}
	for _, command := range undo {
		if !strings.Contains(out, command) {
			t.Errorf("missing %q\n  needed because: it is how the routing half comes off\n\n%s",
				command, out)
		}
	}

	// And it says why, or it reads as a malfunction rather than the feature working.
	if !strings.Contains(out, "meshpd is not running") {
		t.Error("the output does not say what is missing")
	}
}

// Only the parts that are actually installed. Telling someone to remove a table that is not
// there teaches them the output is guesswork, and the next instruction gets ignored too.
func TestOnlyTheRelevantUndoIsOffered(t *testing.T) {
	lockOnly := capture(t, Findings{Blocking: true})
	for _, command := range wglink.EgressUndo() {
		if strings.Contains(lockOnly, command) {
			t.Errorf("offered to undo routing that is not DefaultRoute: %q\n%s", command, lockOnly)
		}
	}

	routeOnly := capture(t, Findings{DefaultRoute: true})
	for _, command := range egresslock.Undo() {
		if strings.Contains(routeOnly, command) {
			t.Errorf("offered to remove a lock that is not installed: %q\n%s", command, routeOnly)
		}
	}
}

// A working full tunnel also refuses traffic. Reporting that as a fault would train people
// to ignore this command on exactly the machines where it matters.
func TestAWorkingFullTunnelIsNotAFault(t *testing.T) {
	f := Findings{Blocking: true, DefaultRoute: true, MeshpdRunning: true, Enrolled: true,
		LiveSessions: 1, InterfacesUp: 1}
	if f.strandedEgress() {
		t.Fatal("a healthy full tunnel was diagnosed as stranded")
	}

	out := capture(t, f)
	for _, command := range egresslock.Undo() {
		if strings.Contains(out, command) {
			t.Errorf("a healthy machine was told to tear down its own protection: %q\n%s",
				command, out)
		}
	}
	if !strings.Contains(out, "on purpose") {
		t.Errorf("the output does not explain that the refusal is deliberate:\n%s", out)
	}
}

// A device that is blocking and has no tunnel is a real situation and the worst one to be
// silent about: nothing gets out at all, and the reason is not obvious from the outside.
func TestALockedMachineWithNoTunnelSaysSo(t *testing.T) {
	out := capture(t, Findings{Blocking: true, DefaultRoute: true, MeshpdRunning: true, Enrolled: true})

	if !strings.Contains(out, "No tunnel is up") {
		t.Errorf("a device blocking with no tunnel did not say so:\n%s", out)
	}
}

// meshp not being the problem is an answer worth giving plainly. Someone runs this because
// their network is broken, and "it is not us" saves them looking here.
func TestAnIdleMachineSaysMeshpIsNotTheCause(t *testing.T) {
	out := capture(t, Findings{})

	if !strings.Contains(out, "not blocking anything") {
		t.Errorf("a machine meshp is not touching was not told so:\n%s", out)
	}
	for _, command := range egresslock.Undo() {
		if strings.Contains(out, command) {
			t.Errorf("offered surgery on a machine with nothing installed: %q\n%s", command, out)
		}
	}
}

// The stranded case is the only fault. Everything else is a description.
func TestOnlyAStrandedMachineIsAFault(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Findings
		want bool
	}{
		{"locked with no daemon", Findings{Blocking: true}, true},
		{"route claimed with no daemon", Findings{DefaultRoute: true}, true},
		{"healthy full tunnel", Findings{Blocking: true, DefaultRoute: true, MeshpdRunning: true}, false},
		{"daemon down and nothing installed", Findings{}, false},
		{"running and idle", Findings{MeshpdRunning: true, Enrolled: true}, false},
	} {
		if got := tc.f.strandedEgress(); got != tc.want {
			t.Errorf("%s: strandedEgress = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Whatever this platform prints has to be typeable as it stands, because the only thing this
// command is for is being read off a screen by somebody who cannot look anything up.
//
// On Linux that means the mark in the hex form `ip rule` takes and the table in the decimal
// form `ip route` takes — the numbers are one value used two ways and each tool wants it
// differently. Asserted through EgressUndo rather than against literals so that a platform
// whose claim is made of routes rather than rules is checked as strictly.
func TestTheUndoCommandsAreTypeableAsPrinted(t *testing.T) {
	out := capture(t, Findings{DefaultRoute: true})

	for _, command := range wglink.EgressUndo() {
		if !strings.Contains(out, command) {
			t.Errorf("%q is not on the screen as it would be typed:\n%s", command, out)
		}
		if strings.Contains(command, "%!") {
			t.Errorf("%q has a formatting error in it", command)
		}
	}
	if runtime.GOOS == "linux" {
		// The two forms one number takes, which is the part a change to either constant
		// would silently get wrong.
		if !strings.Contains(out, "fwmark 0x6d657368") {
			t.Errorf("the mark is not in the hex form `ip rule` takes:\n%s", out)
		}
		if !strings.Contains(out, "flush table 1835365224") {
			t.Errorf("the table is not in the decimal form `ip route` takes:\n%s", out)
		}
	}
	// And the two agree, since one number is used for both by design.
	if wglink.EgressMark != wglink.EgressTable {
		t.Error("the mark and the table have drifted apart")
	}
}

// The command to start meshpd is this machine's, not Linux's.
//
// #66: `doctor` told every platform to run `systemctl start meshpd`, and two of the three
// with a data plane have no systemd. This is the one screen ADR-0011 says must carry
// commands that work — whoever is reading it has no network and cannot look anything up — so
// a command for the wrong operating system is worse than none.
//
// Asserted through startMeshpdCommand rather than against literals, for the reason the undo
// commands are: a test that spelled out the Linux string would pass on the Linux jobs and
// say nothing about anywhere else. Both the macOS and Windows jobs run this package.
func TestTheStartCommandIsForThisMachine(t *testing.T) {
	command := startMeshpdCommand()

	if command == "" {
		t.Fatal("this platform is told nothing about how to start meshpd")
	}
	if strings.Contains(command, "%!") {
		t.Errorf("%q has a formatting error in it", command)
	}

	// Typeable as it stands. The failure this guards against is a sentence where a command
	// should be — "start meshpd however this system starts services" passes a platform check
	// and loses the point #66 is about.
	fields := strings.Fields(strings.TrimPrefix(command, "sudo "))
	if len(fields) == 0 {
		t.Fatalf("%q names no program", command)
	}
	if _, err := exec.LookPath(fields[0]); err != nil && runtime.GOOS != "windows" {
		// meshpd itself will not be on PATH in a test run, which is the honest case here:
		// what matters is that a program is named at all.
		if fields[0] != "meshpd" {
			t.Errorf("%q names %q, which this machine does not have", command, fields[0])
		}
	}

	// And it reaches both screens: the stranded one, and the one a machine with no meshp
	// state shows. Those were separate literals before #66 and only one of them was fixed.
	for _, f := range []Findings{{Blocking: true, DefaultRoute: true}, {}} {
		if out := capture(t, f); !strings.Contains(out, command) {
			t.Errorf("the start command is not on this screen:\n%s", out)
		}
	}
}

// Linux keeps its unit, because deploy/systemd is real. Nothing else names a service
// manager, because meshp does not define one — there is no launchd plist and no Windows
// service in this repository, so a label for either would be a command that fails.
func TestOnlyLinuxIsToldToUseSystemd(t *testing.T) {
	command := startMeshpdCommand()
	switch runtime.GOOS {
	case "linux":
		if !strings.Contains(command, "systemctl") {
			t.Errorf("Linux is not told to use its unit: %q", command)
		}
	default:
		if strings.Contains(command, "systemctl") {
			t.Errorf("%s is told to run systemctl, which it does not have: %q",
				runtime.GOOS, command)
		}
	}
}
