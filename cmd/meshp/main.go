// Command meshp is the user-facing command line interface.
//
// It is unprivileged. Anything that needs to touch the network stack is asked of
// meshpd over a local unix socket, so a user running `meshp status` never needs
// root.
//
// Every command that touches a key or the network stack is a request to meshpd over its
// local socket. Nothing here generates or stores key material: that belongs to the
// privileged process, not to whoever happens to run the CLI.
//
// Today it does seven things, all of them about this device: signing in, enrolling,
// bringing the tunnel up and down, and reporting. Everything an administrator does to a
// network is on the HTTP API and reachable from the web interface, and not from here yet
// — ADR-0032 makes closing that a commitment rather than an intention, and says the
// grammar it will follow when it does: noun then verb, `meshp device list`, in one flat
// namespace where what a caller may do is decided by the permissions on their token
// rather than by which subcommand tree they found.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/meshpnet/meshp/internal/agentapi"
	"github.com/meshpnet/meshp/internal/controlurl"
	"github.com/meshpnet/meshp/internal/version"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Print(usageText())
		os.Exit(2)
	}

	switch args[0] {
	case "--version", "-v", "version":
		fmt.Println(version.String("meshp"))
		return
	case "--help", "-h", "help":
		fmt.Print(usageText())
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := dispatch(ctx, args)
	stop()
	// Help that was asked for is an answer, not a failure: `meshp status --help` exits zero.
	if err != nil && !errors.Is(err, errHelpShown) {
		fail("%v", err)
	}
}

// cmdJoin asks the daemon to enrol this device.
//
// The CLI no longer generates keys or writes them: that happens in meshpd, which runs
// as root and is where private key material belongs. An unprivileged command holding a
// device's identity key was the shortcut this replaces.
func cmdJoin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp join", flag.ContinueOnError)
	controlURL := fs.String("control-url", envOr("MESHP_CONTROL_URL", "http://localhost:8080"),
		"control plane to enrol against")
	socket := fs.String("socket", envOr("MESHP_SOCKET", agentapi.DefaultSocketPath),
		"meshpd's local socket")
	name := fs.String("name", "", "name for this device (defaults to its hostname)")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return usageError(fs)
	}

	// Checked here as well as in the daemon, so a mistyped URL is reported by the command
	// that was mistyped rather than as a failure from a service.
	validated, err := controlurl.Validate(*controlURL)
	if err != nil {
		return err
	}

	client := agentapi.NewClient(*socket, 2*time.Minute)
	res, err := client.Join(ctx, agentapi.JoinRequest{
		Token:      positional[0],
		ControlURL: validated,
		Name:       *name,
	})
	if err != nil {
		return describeDaemonError(err, *socket)
	}

	fmt.Printf("enrolled in network %s\n", res.NetworkID)
	fmt.Printf("  device      %s\n", res.DeviceID)
	fmt.Printf("  interface   %s\n", res.InterfaceName)
	if res.AddressV4 != "" {
		fmt.Printf("  address     %s\n", res.AddressV4)
	}
	if res.AddressV6 != "" {
		fmt.Printf("              %s\n", res.AddressV6)
	}
	fmt.Println()
	// What is true here differs by platform and by privilege, so it is not asserted:
	// the daemon knows, and `meshp status` asks it. What is true everywhere is the
	// limitation below.
	fmt.Println("The daemon is bringing up the interface; run 'meshp status' to see whether it did,")
	fmt.Println("and which relay it is reaching other devices through. Nothing discovers direct")
	fmt.Println("paths yet, so every peer is relayed — which is how meshp is meant to work, not a")
	fmt.Println("temporary state. Direct paths are an optimisation on top (ADR-0002).")
	return nil
}

// cmdStatus reports what the daemon is doing.
func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp status", flag.ContinueOnError)
	socket := fs.String("socket", envOr("MESHP_SOCKET", agentapi.DefaultSocketPath),
		"meshpd's local socket")
	asJSON := fs.Bool("json", false, "print what meshpd reported as JSON, for scripts")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}

	status, err := agentapi.NewClient(*socket, 15*time.Second).Status(ctx)
	if err != nil {
		return describeDaemonError(err, *socket)
	}

	if *asJSON {
		return printStatusJSON(status)
	}

	if !status.Enrolled {
		fmt.Println("not enrolled")
		fmt.Println("  run 'meshp join <token>' to join a network")
		// The resolver here too. It comes up before any membership does, so a device
		// that has not joined anything still has one — and somebody checking whether it
		// bound should not have to enrol first to find out.
		printResolver(status)
		return nil
	}

	if status.Paused {
		// First, and before anything else is described. Somebody reading a status full of
		// disconnected sessions needs to know they asked for that — otherwise they debug
		// their own decision, which is the most frustrating kind of outage.
		fmt.Println("DOWN      this device was taken off the mesh with 'meshp down'")
		fmt.Println("          traffic is using this machine's ordinary network")
		fmt.Println("          run 'sudo meshp up' to put it back")
		fmt.Println()
	}

	fmt.Printf("enrolled  %d network(s)\n", len(status.Memberships))
	fmt.Printf("  identity  %s\n", truncate(status.IdentityPublicKey, 20))
	fmt.Printf("  daemon    %s, up since %s\n", status.Version, status.StartedAt.Format(time.RFC3339))
	printResolver(status)

	for _, m := range status.Memberships {
		fmt.Println()
		fmt.Printf("  network   %s\n", m.NetworkID)
		fmt.Printf("    control     %s\n", m.ControlURL)
		if m.ControlURLAnnounced != "" {
			// The control plane has said it lives somewhere else and this device is not there
			// yet. Shown with the reason, because "never told" and "told, and cannot reach it"
			// look identical from the control plane's side and have different fixes.
			if m.ControlURLRefusal != "" {
				fmt.Printf("      announced %s, not moved: %s\n", m.ControlURLAnnounced, m.ControlURLRefusal)
			} else {
				fmt.Printf("      announced %s, checking it\n", m.ControlURLAnnounced)
			}
		}

		// Two different things, reported separately on purpose. A control-channel session
		// says configuration is arriving; it says nothing about whether traffic can flow.
		if m.Connected {
			fmt.Printf("    session     connected since %s\n", m.ConnectedSince.Format(time.RFC3339))
		} else {
			fmt.Printf("    session     not connected\n")
		}
		fmt.Printf("    applied     version %d\n", m.AppliedStateVersion)
		if m.LastError != "" {
			fmt.Printf("    last error  %s\n", m.LastError)
		}

		tunnel := "not up"
		if m.TunnelUp {
			tunnel = "up"
			if m.TunnelKind != "" {
				// Which implementation, because the difference in throughput is large and
				// there is otherwise no way to tell from here (ADR-0015).
				tunnel = "up, " + m.TunnelKind
			}
		}
		fmt.Printf("    interface   %s (%s)\n", m.InterfaceName, tunnel)
		if m.ListenPort != 0 {
			fmt.Printf("    listening   udp/%d\n", m.ListenPort)
		}
		if m.AddressV4 != "" {
			fmt.Printf("    address     %s\n", m.AddressV4)
		}
		if m.AddressV6 != "" {
			fmt.Printf("                %s\n", m.AddressV6)
		}
		fmt.Printf("    wg key      %s\n", truncate(m.WireGuardPublicKey, 20))
		printRelay(m.Relay)
		fmt.Printf("    joined      %s\n", m.JoinedAt.Format(time.RFC3339))
	}
	return nil
}

// printStatusJSON prints the daemon's answer as it stands, for anything scripting against it
// (#62).
//
// Exactly agentapi.Status: no field added, renamed or left out here. The struct is already
// what crosses meshpd's socket, so it is an interface already, and a second shape for scripts
// would be one more thing to keep in step with it. Nothing needs redacting either — Invariant 1
// keeps private key material off that socket, so what arrives here is public by construction.
func printStatusJSON(status agentapi.Status) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	// A control URL with a query string should read as it was typed, not as \u0026.
	enc.SetEscapeHTML(false)
	return enc.Encode(status)
}

// printRelay reports how this device reaches peers it has no direct path to.
//
// Which today is all of them (ADR-0002), so this is the line that explains a mesh where
// every peer is configured and nothing answers. The failures are separated because they
// have different fixes: no credential is a control-plane problem, no connection is a
// network problem, and a connection carrying nothing in one direction is usually a
// firewall.
func printRelay(r *agentapi.RelayStatus) {
	if r == nil {
		return
	}
	switch {
	case r.Connected:
		fmt.Printf("    relay       %s via %s\n", r.RelayID, r.Endpoint)
		if r.Reflexive != "" {
			// The address the relay sees, which nothing on this host can work out for
			// itself and which is the first thing to look at when a direct path never forms.
			fmt.Printf("      seen as   %s\n", r.Reflexive)
		}
	case r.RelayID == "":
		fmt.Printf("    relay       none offered by this network\n")
	case !r.HasToken && r.Refusal != "":
		fmt.Printf("    relay       %s, not authorised: %s\n", r.RelayID, r.Refusal)
	case !r.HasToken:
		fmt.Printf("    relay       %s, waiting for a credential\n", r.RelayID)
	default:
		fmt.Printf("    relay       %s, not connected\n", r.RelayID)
	}
	if !r.Connected && r.LastError != "" {
		fmt.Printf("      error     %s\n", r.LastError)
	}
	if r.PeersRelayed > 0 {
		fmt.Printf("      peers     %d relayed, %d sent, %d received",
			r.PeersRelayed, r.PacketsRelayed, r.PacketsDelivered)
		if r.Dropped > 0 {
			fmt.Printf(", %d dropped", r.Dropped)
		}
		fmt.Println()
	}
}

// describeDaemonError turns a socket failure into an instruction.
//
// "connection refused" is not an answer anyone can act on. Whether meshpd is not
// running, or is running and will not talk to this user, leads to entirely different
// next steps, so they are named separately.
func describeDaemonError(err error, socket string) error {
	switch {
	case errors.Is(err, agentapi.ErrNoDaemon):
		return fmt.Errorf("meshpd is not running (socket %s)\n"+
			"  start it with: sudo meshpd", socket)
	case errors.Is(err, agentapi.ErrPermission):
		return fmt.Errorf("not permitted to talk to meshpd on %s\n"+
			"  run this with sudo, or start meshpd with --socket-group to allow a group", socket)
	default:
		return err
	}
}

// truncate shortens a key for display. Public keys are not secret, but a terminal
// full of base64 is unreadable.
// printResolver says where names are answered, or that they are not.
//
// The negative case is stated rather than omitted: a device that resolves no names looks
// identical to one whose resolver failed to bind, and telling those apart is the whole
// reason somebody is reading this line.
func printResolver(status agentapi.Status) {
	if status.Resolver == "" {
		fmt.Println("  resolver  not running; names will not resolve, addresses still work")
		return
	}
	fmt.Printf("  resolver  %s", status.Resolver)
	if len(status.ResolverSuffixes) > 0 {
		fmt.Printf(" for %s", strings.Join(status.ResolverSuffixes, ", "))
	} else {
		fmt.Print(" (no names yet)")
	}
	fmt.Println()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "meshp: "+format+"\n", args...)
	os.Exit(1)
}
