package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/meshpnet/meshp/internal/cliapi"
)

// What people may do (ADR-0024 §4): the roles an organisation can grant, and who holds them.
//
// #213 advertised `group <list|create|add|remove>`, and there is no such noun because there
// are no groups to manage. The `groups` and `group_members` tables have sat unread since the
// first migration, and ADR-0024 says why: they describe an ACL model where policy names
// people rather than tags, which "needs its own record". No route reads or writes them, and
// the rule for this CLI is that it is a client of the API rather than a second way in.
//
// What the API does have is roles, and binding one to a person is the thing "add alice to
// the admins" was reaching for. A role is a set of permissions rather than a set of people,
// though, so calling this `group` would have been the translation ADR-0001 warns about —
// worth it for "exit node", not worth it here, where the honest word is shorter.

func cmdRoleList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp role list", flag.ContinueOnError)
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	client, _, err := signedIn()
	if err != nil {
		return err
	}
	orgID, err := myOrganization(ctx, client)
	if err != nil {
		return err
	}
	roles, err := orgRoles(ctx, client, orgID)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ROLE\tNAME\tPERMISSIONS\tDEFINED BY")
	for _, r := range roles {
		// Said because it decides whether editing it would last: the built-ins are
		// reconciled from the permission catalogue every time the control plane starts.
		by := "meshp"
		if !r.Builtin {
			by = "this organisation"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", r.Slug, r.Name, len(r.Permissions), by)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Println("\n'meshp role show <role>' says what each permission allows.")
	return nil
}

// permission is one entry of GET /api/v1/permissions: the catalogue, with what each means.
type permission struct {
	Name        string `json:"permission"`
	Description string `json:"description"`
	Scope       string `json:"scope"`
}

func cmdRoleShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp role show", flag.ContinueOnError)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, _, err := signedIn()
	if err != nil {
		return err
	}
	orgID, err := myOrganization(ctx, client)
	if err != nil {
		return err
	}
	roles, err := orgRoles(ctx, client, orgID)
	if err != nil {
		return err
	}
	if err := checkRole(roles, rest[0]); err != nil {
		return err
	}
	var role orgRole
	for _, r := range roles {
		if r.Slug == rest[0] {
			role = r
		}
	}

	// The descriptions are the control plane's, so this says what the deployment it is
	// talking to means by each name rather than what a copy compiled in here once meant.
	var catalogue struct {
		Permissions []permission `json:"permissions"`
	}
	if err := client.Do(ctx, http.MethodGet, "/api/v1/permissions", nil, &catalogue); err != nil {
		return err
	}
	described := map[string]permission{}
	for _, p := range catalogue.Permissions {
		described[p.Name] = p
	}

	fmt.Printf("%s  %s\n\n", role.Slug, role.Name)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "PERMISSION\tHELD IN\tALLOWS")
	for _, name := range role.Permissions {
		p := described[name]
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", name, orDash(p.Scope), orDash(p.Description))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	// The rule that makes a narrowed grant safe, stated where somebody is deciding whether to
	// narrow one: a technician given a role in one customer's network cannot create accounts
	// across the organisation that customer sits in.
	fmt.Println("\nGranted in one network, only the permissions held in a network come with it.")
	return nil
}

func cmdRoleGrant(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp role grant", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Only in this network; without it the grant reaches the whole organisation")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(fs)
	}
	role := rest[0]
	client, _, orgID, target, err := resolveUser(ctx, rest[1])
	if err != nil {
		return err
	}
	if err := knownRole(ctx, client, orgID, role); err != nil {
		return err
	}

	// Only what was typed on this command, never what `meshp network use` chose. Leaving
	// the flag off grants the role across the organisation, which is the API's own default
	// and the more powerful of the two; narrowing it silently to whichever network somebody
	// happened to select last week would make the scope of a permission depend on an
	// earlier, unrelated command.
	scope, networkID, err := grantScope(ctx, client, *wantNetwork)
	if err != nil {
		return err
	}

	held, err := userBindings(ctx, client, orgID, target.ID)
	if err == nil {
		if _, err := findBinding(held, role, networkID); err == nil {
			fmt.Printf("%s already holds %s %s.\n", target.Email, role, scope)
			return nil
		}
	}

	body := map[string]any{"role": role}
	if networkID != "" {
		body["network_id"] = networkID
	}
	if err := client.Do(ctx, http.MethodPost,
		"/api/v1/organizations/"+orgID+"/users/"+target.ID+"/roles", body, nil); err != nil {
		return err
	}
	fmt.Printf("%s now holds %s %s.\n", target.Email, role, scope)
	return nil
}

// grantScope resolves --network into the words for it and the id the API takes. No network
// is the organisation, and is said as such rather than left as an absence.
func grantScope(ctx context.Context, client *cliapi.Client, want string) (string, string, error) {
	if want == "" {
		return "across the organisation", "", nil
	}
	net, err := chooseNetwork(ctx, client, want, "")
	if err != nil {
		return "", "", err
	}
	return "in " + net.qualified(), net.ID, nil
}

func cmdRoleRevoke(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp role revoke", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "The grant narrowed to this network; without it, the organisation-wide one")
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(fs)
	}
	role := rest[0]
	client, cred, orgID, target, err := resolveUser(ctx, rest[1])
	if err != nil {
		return err
	}
	scope, networkID, err := grantScope(ctx, client, *wantNetwork)
	if err != nil {
		return err
	}
	held, err := userBindings(ctx, client, orgID, target.ID)
	if err != nil {
		return err
	}
	binding, err := findBinding(held, role, networkID)
	if err != nil {
		return fmt.Errorf("%s does not hold %s %s; %w", target.Email, role, scope, err)
	}

	question := fmt.Sprintf("Take %s %s away from %s? It applies from their next request.",
		role, scope, target.Email)
	if strings.EqualFold(target.Email, cred.Email) {
		// The CLI's token carries its owner's permissions as they are at each request, so
		// this narrows the tool somebody is using to run it.
		question = fmt.Sprintf("That is you. Taking away %s %s narrows what this CLI can do "+
			"from the next command. Continue?", role, scope)
	}
	if err := confirm(*yes, question); err != nil {
		return err
	}
	if err := client.Do(ctx, http.MethodDelete,
		"/api/v1/organizations/"+orgID+"/users/"+target.ID+"/roles/"+binding.ID, nil, nil); err != nil {
		return err
	}
	fmt.Printf("%s no longer holds %s %s.\n", target.Email, role, scope)
	return nil
}

// findBinding picks the grant a revoke means: this role, at exactly this scope.
//
// Scope is part of the identity rather than a filter. The same role can be held across the
// organisation and again in one network, and those are two grants — so without --network
// the organisation-wide one is meant, as it was when it was granted without one, and a grant
// narrowed to a network is never taken away by a command that did not name it.
func findBinding(held []roleBinding, role, networkID string) (roleBinding, error) {
	for _, b := range held {
		if b.Role != role {
			continue
		}
		if networkID == "" && b.Scope == "organization" {
			return b, nil
		}
		if networkID != "" && b.NetworkID == networkID {
			return b, nil
		}
	}
	if len(held) == 0 {
		return roleBinding{}, errors.New("they hold no roles at all")
	}
	what := make([]string, 0, len(held))
	for _, b := range held {
		what = append(what, b.Role+" "+b.where())
	}
	return roleBinding{}, fmt.Errorf("they hold %s", strings.Join(what, "; "))
}
