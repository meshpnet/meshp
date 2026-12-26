package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/meshpnet/meshp/internal/agentapi"
	"github.com/meshpnet/meshp/internal/controlurl"
)

// cmdSetControlURL points this device at its control plane's new address.
//
// A verb about this device, beside join, up and down, rather than a noun from the API: it
// acts on the machine it runs on, through the daemon's socket, and there is no control plane
// on the other side of it to be a noun of (ADR-0032 §2). The name is the flag join takes,
// because whoever enrolled this device typed `--control-url` to do it and that is the word they
// will look for when the address changes.
//
// It is the half of ADR-0034 that works when the other half cannot: a move nobody announced,
// or one announced after the old address had already stopped answering. And it is what makes
// the state file stop being the way to do this.
func cmdSetControlURL(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp set-control-url", flag.ContinueOnError)
	socket := fs.String("socket", envOr("MESHP_SOCKET", agentapi.DefaultSocketPath), "meshpd's local socket")
	network := fs.String("network", "",
		"the network whose control plane moved; needed only when this device is in networks with different control planes")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return errors.New("usage: meshp set-control-url <url> [--network ID]")
	}

	// Here as well as in the daemon, so a mistyped address is reported by the command that was
	// mistyped rather than as a refusal from a service — the same reason join checks.
	validated, err := controlurl.Validate(positional[0])
	if err != nil {
		return err
	}
	var networkID uuid.UUID
	if *network != "" {
		if networkID, err = uuid.Parse(*network); err != nil {
			return fmt.Errorf("--network %q is not a network id; 'meshp status' lists them", *network)
		}
	}

	// Long enough for the daemon to hold a session at the new address before it answers,
	// which is the point of asking it rather than editing a file.
	res, err := agentapi.NewClient(*socket, 2*time.Minute).SetControlURL(ctx, agentapi.SetControlURLRequest{
		ControlURL: validated,
		NetworkID:  networkID,
	})
	if err != nil {
		var refusal *agentapi.Error
		if errors.As(err, &refusal) {
			return fmt.Errorf("nothing was changed: %s", refusal.Message)
		}
		return describeDaemonError(err, *socket)
	}

	moved := 0
	for _, m := range res.Memberships {
		if m.Changed {
			moved++
			fmt.Printf("network %s  %s -> %s\n", m.NetworkID, m.From, m.To)
		} else {
			fmt.Printf("network %s  already at %s\n", m.NetworkID, m.To)
		}
	}
	if moved > 0 {
		fmt.Println()
		fmt.Println("This device held an authenticated session at the new address before anything was")
		fmt.Println("written down, and is reconnecting there now. Tunnels were not interrupted.")
	}
	return nil
}
