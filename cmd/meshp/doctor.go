package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/meshpnet/meshp/internal/agentapi"
	"github.com/meshpnet/meshp/internal/egresslock"
	"github.com/meshpnet/meshp/internal/wglink"
)

// cmdDoctor explains what meshp is doing to this machine's network.
//
// ADR-0011 asks for it by name and adds the requirement that shapes everything here: it must
// work "on a machine with no internet access". That is not a nice-to-have. The person
// running this is at a console on a host that cannot reach anything, quite possibly because
// meshp refused to let it — so this contacts nothing. It reads the kernel and the local
// socket, and every one of those answers is available on a machine that is completely cut
// off.
//
// The ADR also predicts the support ticket: "There will also be support tickets from users
// whose network broke because a laptop lost its tunnel and correctly refused to leak. That
// is the intended behaviour, and the error message is the product." This command is that
// error message, so it says what is refusing traffic, why, and how to undo it by hand —
// because someone who cannot reach the internet cannot look it up either.
func cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp doctor", flag.ContinueOnError)
	socket := fs.String("socket", envOr("MESHP_SOCKET", agentapi.DefaultSocketPath),
		"meshpd's local socket")
	asJSON := fs.Bool("json", false, "print the findings as one JSON object, for monitoring")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	return tell(examine(ctx, *socket), *socket, *asJSON)
}

// examine establishes what it can without reaching anything.
func examine(ctx context.Context, socket string) Findings {
	f := Findings{}

	// The kernel first, and deliberately before the daemon. What is refusing this machine's
	// traffic is in the kernel whether or not anything is running, and the case that brought
	// someone here is usually the one where nothing is.
	f.Blocking = egresslock.Held(ctx)
	f.DefaultRoute, _ = wglink.EgressHeld()

	// A short timeout: an unresponsive daemon should not make the one command that explains
	// an outage hang for the length of an ordinary status call.
	status, err := agentapi.NewClient(socket, 3*time.Second).Status(ctx)
	f.MeshpdRunning = err == nil
	if err == nil {
		f.Enrolled = status.Enrolled
		for _, m := range status.Memberships {
			if m.Connected {
				f.LiveSessions++
			}
			if m.TunnelUp {
				f.InterfacesUp++
			}
		}
	}
	return f
}

// tell reports the findings, to a person or to a script, and decides the exit status — the
// same way for both, so a fleet alerting on the exit code and one alerting on the diagnosis
// hear the same thing.
func tell(f Findings, socket string, asJSON bool) error {
	if asJSON {
		if err := printFindingsJSON(f); err != nil {
			return err
		}
	} else {
		report(f, socket)
	}
	if f.strandedEgress() {
		// Non-zero because something is refusing this machine's traffic and nothing is
		// managing it. Anything else — including a healthy full tunnel, which also refuses
		// traffic — is not a fault and must not be reported as one.
		return errStranded
	}
	return nil
}

// errStranded is returned when the machine is refusing traffic with nothing to undo it.
var errStranded = fmt.Errorf("meshp: egress is being refused and meshpd is not running")

// Findings is what could be established without reaching anything, and what `meshp doctor
// --json` prints (#68).
//
// Exported, with its JSON names fixed, because those names are an interface: a fleet operator
// alerts on them to learn that a laptop is refusing traffic before its owner notices. Rename a
// field and somebody's alert goes quiet. A field can be added; none should change its name or
// its meaning.
//
// The prose is deliberately not in here. It is written to be read aloud to somebody with no
// network and will be reworded, which is exactly what a field to match on must not be.
type Findings struct {
	// Diagnosis is the field to alert on: one word for which situation this is. It is derived
	// from the rest, and filled in when the findings are printed.
	Diagnosis Diagnosis `json:"diagnosis"`

	// Blocking is whether a fail-closed lock is installed: firewall rules refusing traffic
	// that would leave other than through the tunnel.
	Blocking bool `json:"blocking"`
	// DefaultRoute is whether a default route is claimed through the tunnel.
	DefaultRoute bool `json:"default_route"`

	// MeshpdRunning is whether meshpd answered on its socket. A doctor refused by the socket's
	// permissions cannot tell that from meshpd not running, and reports false; run it with
	// sudo.
	MeshpdRunning bool `json:"meshpd_running"`
	// Enrolled, LiveSessions and InterfacesUp are meshpd's answers, and false or zero when it
	// gave none.
	Enrolled     bool `json:"enrolled"`
	LiveSessions int  `json:"live_sessions"`
	InterfacesUp int  `json:"interfaces_up"`
}

// Diagnosis is doctor's verdict in one word.
type Diagnosis string

// Every verdict doctor reaches. Each is one of the screens report prints, and the order of
// diagnose is the order of those screens.
const (
	// Stranded is the fault, and the only one: the kernel is refusing traffic and meshpd is not
	// running to undo it. doctor exits non-zero for this and nothing else.
	Stranded Diagnosis = "stranded"
	// FullTunnelDown is a full tunnel with no tunnel up: everything is refused, on purpose,
	// until meshpd restores one. meshpd is running and will.
	FullTunnelDown Diagnosis = "full_tunnel_down"
	// FullTunnel is everything going through the tunnel, as configured.
	FullTunnel Diagnosis = "full_tunnel"
	// NotRunning is meshpd not running, with nothing of meshp's refusing traffic.
	NotRunning Diagnosis = "not_running"
	// NotEnrolled is meshpd running, in no network.
	NotEnrolled Diagnosis = "not_enrolled"
	// Idle is meshp not interfering with this machine's traffic at all.
	Idle Diagnosis = "idle"
)

// diagnoses is every verdict with what it means, for --help. Listed from here so that the
// documentation of the field people alert on cannot fall behind the code that sets it.
var diagnoses = []struct {
	is    Diagnosis
	means string
}{
	{Stranded, "refusing traffic, and meshpd is not running to undo it"},
	{FullTunnelDown, "sending everything through a tunnel that is not up"},
	{FullTunnel, "sending everything through the tunnel, on purpose"},
	{NotRunning, "meshpd is not running, and nothing is being refused"},
	{NotEnrolled, "meshpd is running, and this device is in no network"},
	{Idle, "meshp is not interfering with this machine's traffic"},
}

// diagnosisList is the verdicts as an indented list, for the help to print as it stands.
func diagnosisList() string {
	rows := make([][2]string, 0, len(diagnoses))
	for _, d := range diagnoses {
		rows = append(rows, [2]string{string(d.is), d.means})
	}
	return strings.TrimSuffix(columns(rows), "\n")
}

// diagnose names the situation. report prints one screen per answer, so the word a script
// matches on and the prose a person reads cannot describe different machines.
func (f Findings) diagnose() Diagnosis {
	switch {
	case f.strandedEgress():
		return Stranded
	case f.Blocking || f.DefaultRoute:
		if f.InterfacesUp == 0 {
			return FullTunnelDown
		}
		return FullTunnel
	case !f.MeshpdRunning:
		return NotRunning
	case !f.Enrolled:
		return NotEnrolled
	default:
		return Idle
	}
}

// strandedEgress is the situation this command exists for: the kernel is refusing traffic
// and the thing that would undo it is not running.
func (f Findings) strandedEgress() bool {
	return (f.Blocking || f.DefaultRoute) && !f.MeshpdRunning
}

// printFindingsJSON prints the findings as one object, with the diagnosis filled in.
func printFindingsJSON(f Findings) error {
	f.Diagnosis = f.diagnose()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(f)
}

// startMeshpdCommand is how meshpd is started on this machine, as something typeable.
//
// The whole of #66. `doctor` told everybody to run `systemctl start meshpd`, which is a
// command two of the three platforms with a data plane do not have — and this is the one
// screen ADR-0011 says has to carry commands that work, because whoever is reading it has no
// network and cannot look anything up.
//
// Every platform that can supervise the agent now names the thing that supervises it: the
// unit under deploy/systemd, the daemon under deploy/launchd, and the service registered with
// the control manager. Anything else gets the binary, which is what is true there.
//
// All three names are load-bearing, and a command naming one wrongly fails for somebody with
// no network reading the one screen ADR-0011 says has to carry commands that work.
// internal/deploycheck reads the unit, the plist and agentapi.WindowsServiceName and holds
// these to them.
func startMeshpdCommand() string {
	switch runtime.GOOS {
	case "linux":
		return "sudo systemctl start meshpd"
	case "darwin":
		// kickstart rather than bootstrap: bootstrap is for a plist not yet loaded and fails
		// with "service already loaded" once it is, which is the state anybody reading this
		// is most likely in. kickstart starts it either way.
		return "sudo launchctl kickstart -k system/net.meshp.meshpd"
	case "windows":
		// sc.exe rather than Start-Service, because this is printed to whatever shell
		// somebody is in and cmd.exe has no PowerShell cmdlets. The trailing space in
		// `start= auto` is sc.exe's own syntax and is not a typo, which is why installing is
		// documented rather than printed here.
		return "sc.exe start " + agentapi.WindowsServiceName
	default:
		return "sudo meshpd"
	}
}

// startMeshpdHint is the same command in a sentence, for the branch that is prose rather
// than a block somebody types.
func startMeshpdHint() string {
	return "Start it with '" + startMeshpdCommand() + "'."
}

func report(f Findings, socket string) {
	switch d := f.diagnose(); d {
	case Stranded:
		fmt.Println("This machine is refusing network traffic, and meshpd is not running.")
		fmt.Println()
		fmt.Println("meshp was set up to send everything through its tunnel, and to block")
		fmt.Println("traffic that would leave any other way rather than let it out in the")
		fmt.Println("clear. That block is a firewall rule, so it survived meshpd stopping.")
		fmt.Println("It is doing what it was asked to do; there is nothing to reach.")
		fmt.Println()
		fmt.Println("Starting meshpd again removes it:")
		fmt.Println()
		fmt.Println("    " + startMeshpdCommand())
		fmt.Println()
		fmt.Println("If meshpd will not start, undo it by hand:")
		fmt.Println()
		if f.Blocking {
			// From the platform that installed it, for the reason the routing half below
			// gives. Until macOS grew a lock of its own this said `nft delete table` on
			// every operating system, which is the #156 mistake with a different command.
			for _, command := range egresslock.Undo() {
				fmt.Printf("    %s\n", command)
			}
		}
		if f.DefaultRoute {
			// From the platform that made the claim, not written here. A command for the
			// wrong operating system is worse than none, and whoever is reading this is at
			// a console on a machine with no network.
			for _, command := range wglink.EgressUndo() {
				fmt.Printf("    %s\n", command)
			}
		}
		fmt.Println()
		fmt.Println("Starting meshpd and undoing it by hand both restore this machine's")
		fmt.Println("ordinary networking, and every command above is safe to run more than")
		fmt.Println("once. meshpd puts back whatever it needs when it next starts.")

	case FullTunnel, FullTunnelDown:
		fmt.Println("This machine is sending everything through its tunnel.")
		fmt.Println()
		fmt.Println("Traffic that would leave any other way is refused on purpose, so a")
		fmt.Println("dropped tunnel cannot quietly put your real address back on the wire.")
		fmt.Println("If something cannot connect, that is the reason.")
		fmt.Println()
		fmt.Printf("  meshpd          running, %d live session(s)\n", f.LiveSessions)
		fmt.Printf("  tunnel          %d interface(s) up\n", f.InterfacesUp)
		fmt.Printf("  blocking        %v\n", f.Blocking)
		fmt.Printf("  default route   %v\n", f.DefaultRoute)
		if d == FullTunnelDown {
			fmt.Println()
			fmt.Println("No tunnel is up, so nothing can get out at all. meshpd is running")
			fmt.Println("and will restore it when it can reach its control plane.")
		}

	case NotRunning:
		fmt.Println("meshpd is not running, and it is not blocking anything.")
		fmt.Println()
		fmt.Printf("  socket   %s\n", socket)
		fmt.Println()
		fmt.Println("Whatever is wrong with this machine's network, meshp is not the")
		fmt.Println("cause. " + startMeshpdHint())

	case NotEnrolled:
		fmt.Println("meshpd is running and this device has not joined a network.")
		fmt.Println()
		fmt.Println("Nothing is being blocked or routed. Run 'meshp join <token>'.")

	default: // Idle
		fmt.Println("Nothing here is interfering with this machine's networking.")
		fmt.Println()
		fmt.Printf("  meshpd          running, %d live session(s)\n", f.LiveSessions)
		fmt.Printf("  tunnel          %d interface(s) up\n", f.InterfacesUp)
		fmt.Println("  blocking        false")
		fmt.Println("  default route   false")
		fmt.Println()
		fmt.Println("Traffic goes wherever it would have gone without meshp, except for")
		fmt.Println("the addresses inside your network.")
	}
}
