package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/meshpnet/meshp/internal/cliapi"
	"github.com/meshpnet/meshp/internal/clicred"
)

// Relays (ADR-0002, #128): the deployment's, rather than any organisation's.
//
// **These verbs use MESHP_ADMIN_TOKEN, and nothing else will do.** The routes are behind the
// administrative token by design — the permission families are `network.` and
// `organization.`, a relay is neither, and the API says it would rather not invent a third
// for two routes (internal/api/api.go). So no role grants this, and the token `meshp login`
// minted is refused with that explanation. The CLI does not get round it, because it is a
// client with no privileges of its own (ADR-0031 §4): anything it does, a credential can do,
// and this is the credential that can.
//
// It is read from the environment for each command and never stored. The credentials file
// holds one person's revocable token; the deployment's root secret does not belong beside
// it, and does not belong in a flag, where it would sit in shell history and in ps.
//
// #213's help offered `relay ping`. The question behind it, whether a relay is up, is one the
// control plane asks every relay itself (ADR-0036), and `relay list` shows the answer. The path
// from this machine is a different question, and `meshp status` answers that one for the relay
// its daemon is using.

type relay struct {
	Slug       string     `json:"relay"`
	Endpoints  []string   `json:"endpoints"`
	State      string     `json:"state"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt *time.Time `json:"last_seen_at"`

	// What the relay says about itself, and the control plane's reading of it (ADR-0036).
	// Nil and empty mean not known, never none: a control plane older than the question
	// sends none of these, and one that cannot hear a relay sends null.
	Health   string `json:"health"`
	Sessions *int   `json:"sessions"`
	Drained  *bool  `json:"drained"`
	Faults   []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"faults"`
}

// errNoAdminToken is what a relay verb says when it has nothing to act with. It names the
// variable, because that is the only thing that will help, and says why a login will not.
var errNoAdminToken = errors.New("relays belong to the deployment, and the control plane takes " +
	"only its administrative token for them; no role grants this, so 'meshp login' cannot. " +
	"Set MESHP_ADMIN_TOKEN in this shell to the value meshp-control runs with")

// relayControlURL decides which control plane a relay verb talks to: the one named on the
// command (or in MESHP_CONTROL_URL), else the one this person signed in to.
func relayControlURL(given, signedInTo string) (string, error) {
	if given != "" {
		return given, nil
	}
	if signedInTo != "" {
		return signedInTo, nil
	}
	return "", errors.New("say which control plane: --control-url, or MESHP_CONTROL_URL")
}

// relayClient is a client holding the administrative token, for the one control plane meant.
func relayClient(given string) (*cliapi.Client, string, error) {
	token := os.Getenv("MESHP_ADMIN_TOKEN")
	if token == "" {
		return nil, "", errNoAdminToken
	}
	stored := ""
	if cred, err := clicred.Load(); err == nil {
		stored = cred.ControlURL
	}
	url, err := relayControlURL(given, stored)
	if err != nil {
		return nil, "", err
	}
	client, err := cliapi.New(url, token)
	return client, url, err
}

// explainRefusal turns the control plane refusing MESHP_ADMIN_TOKEN into which of two
// mistakes it was: a token from another deployment, or a credential that is not that token.
func explainRefusal(url string, err error) error {
	var apiErr *cliapi.Error
	if errors.As(err, &apiErr) && apiErr.Unauthorised() {
		return fmt.Errorf("%s does not accept that MESHP_ADMIN_TOKEN; it has to be the value "+
			"this control plane was started with", url)
	}
	return err
}

func listRelays(ctx context.Context, client *cliapi.Client, url string) ([]relay, error) {
	var body struct {
		Relays []relay `json:"relays"`
	}
	if err := client.Do(ctx, http.MethodGet, "/api/v1/relays", nil, &body); err != nil {
		return nil, explainRefusal(url, err)
	}
	return body.Relays, nil
}

// findRelay resolves a relay by the name MESHP_RELAYS gave it.
func findRelay(relays []relay, want string) (relay, error) {
	names := make([]string, 0, len(relays))
	for _, r := range relays {
		if strings.EqualFold(r.Slug, want) {
			return r, nil
		}
		names = append(names, r.Slug)
	}
	if len(names) == 0 {
		return relay{}, fmt.Errorf("no relay called %q; this deployment has none, and MESHP_RELAYS is what names them", want)
	}
	return relay{}, fmt.Errorf("no relay called %q; there are %s", want, strings.Join(names, ", "))
}

func cmdRelayList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp relay list", flag.ContinueOnError)
	controlURL := fs.String("control-url", envOr("MESHP_CONTROL_URL", ""), "Which control plane")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	client, url, err := relayClient(*controlURL)
	if err != nil {
		return err
	}
	relays, err := listRelays(ctx, client, url)
	if err != nil {
		return err
	}
	if len(relays) == 0 {
		// The consequence, not only the fact: relaying is how every peer is reached today.
		fmt.Printf("%s offers no relays, so devices on it cannot reach each other (ADR-0002).\n", url)
		return nil
	}
	return writeRelays(os.Stdout, relays)
}

// writeRelays prints the relays and then what somebody retiring one needs said in words:
// whether it is safe to switch off yet, and what is wrong with any that has a fault.
func writeRelays(out io.Writer, relays []relay) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "RELAY\tSTATE\tHEALTH\tSESSIONS\tENDPOINTS\tLAST SEEN")
	for _, r := range relays {
		health, sessions, seen := "unknown", "unknown", "never"
		if r.Health != "" {
			health = r.Health
		}
		if r.Sessions != nil {
			sessions = strconv.Itoa(*r.Sessions)
		}
		if r.LastSeenAt != nil {
			seen = r.LastSeenAt.Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Slug, r.State, health, sessions, strings.Join(r.Endpoints, ", "), seen)
	}
	if err := w.Flush(); err != nil {
		return err
	}

	var notes []string
	for _, r := range relays {
		if note := drainNote(r); note != "" {
			notes = append(notes, note)
		}
		for _, f := range r.Faults {
			notes = append(notes, r.Slug+" "+f.Message+".")
		}
	}
	if len(notes) > 0 {
		_, _ = fmt.Fprintln(out)
		for _, note := range notes {
			_, _ = fmt.Fprintln(out, note)
		}
	}
	return nil
}

// drainNote says whether a relay taken out of service can be switched off, or nothing for one
// still in service. The verdict is the control plane's; working it out here from a session
// count would be a second opinion about the same relay.
func drainNote(r relay) string {
	switch {
	case r.State == "active":
		return ""
	case r.Drained == nil:
		return r.Slug + " is " + r.State + ", and whether it still holds sessions is not known, " +
			"because the control plane is not hearing from it."
	case *r.Drained:
		return r.Slug + " is " + r.State + " and holds no sessions; it is safe to switch off."
	case r.Sessions != nil:
		return fmt.Sprintf("%s is %s and still holds %s.", r.Slug, r.State, sessionCount(*r.Sessions))
	default:
		return r.Slug + " is " + r.State + " and still holds sessions."
	}
}

func sessionCount(n int) string {
	if n == 1 {
		return "1 session"
	}
	return strconv.Itoa(n) + " sessions"
}

func cmdRelayDrain(ctx context.Context, args []string) error {
	return setRelayState(ctx, "drain", "draining", args)
}

func cmdRelayDisable(ctx context.Context, args []string) error {
	return setRelayState(ctx, "disable", "disabled", args)
}

func cmdRelayEnable(ctx context.Context, args []string) error {
	return setRelayState(ctx, "enable", "active", args)
}

func setRelayState(ctx context.Context, name, state string, args []string) error {
	fs := flag.NewFlagSet("meshp relay "+name, flag.ContinueOnError)
	controlURL := fs.String("control-url", envOr("MESHP_CONTROL_URL", ""), "Which control plane")
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, url, err := relayClient(*controlURL)
	if err != nil {
		return err
	}
	relays, err := listRelays(ctx, client, url)
	if err != nil {
		return err
	}
	target, err := findRelay(relays, rest[0])
	if err != nil {
		return err
	}
	if target.State == state {
		// Not sent: every change of state is an audit event, and a trail full of changes
		// that changed nothing is one nobody can read backwards.
		fmt.Printf("%s is already %s.\n", target.Slug, state)
		return nil
	}
	if state == "disabled" {
		holds := ""
		if target.Sessions != nil && *target.Sessions > 0 {
			holds = " It holds " + sessionCount(*target.Sessions) + " now."
		}
		if err := confirm(*yes, fmt.Sprintf(
			"Disable %s on %s? Agents stop being told about it, and anything still using it "+
				"loses that path the next time it reconnects.%s", target.Slug, url, holds)); err != nil {
			return err
		}
	}

	var out struct {
		Relay string `json:"relay"`
		State string `json:"state"`
		Note  string `json:"note"`
	}
	body := map[string]any{"state": state}
	if err := client.Do(ctx, http.MethodPut, "/api/v1/relays/"+target.Slug+"/state", body, &out); err != nil {
		return explainRefusal(url, err)
	}
	// The control plane's own account of what the state does, because "draining" does not
	// mean what somebody about to turn a machine off might assume.
	fmt.Printf("%s is %s.\n", out.Relay, out.State)
	if out.Note != "" {
		fmt.Println(out.Note)
	}
	return nil
}
