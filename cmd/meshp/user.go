package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/meshpnet/meshp/internal/cliapi"
	"github.com/meshpnet/meshp/internal/clicred"
)

// People (ADR-0024): the accounts that sign in to this control plane, in the organisation the
// signed-in person belongs to.
//
// #213 called the verb that adds somebody `invite`, and it is `create` here because that is
// what the API does. Nothing is sent anywhere — a deployment need not have a mail server
// (ADR-0024 §6) — so an account is made with a password the administrator chooses and hands
// over, and a verb promising an invitation would be describing a feature that does not exist.

// orgUser is one row of GET /api/v1/organizations/{id}/users.
type orgUser struct {
	ID        string    `json:"user_id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Suspended bool      `json:"suspended"`
}

// roleBinding is one role somebody holds, as GET …/users/{id}/roles answers it.
type roleBinding struct {
	ID        string    `json:"binding_id"`
	Role      string    `json:"role"`
	Name      string    `json:"name"`
	Scope     string    `json:"scope"`
	NetworkID string    `json:"network_id"`
	Network   string    `json:"network"`
	GrantedAt time.Time `json:"granted_at"`
}

// orgRole is one role an organisation can grant, as GET …/roles answers it.
type orgRole struct {
	Slug        string   `json:"role"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Builtin     bool     `json:"builtin"`
}

// orgRoles reads what an organisation can grant: the four built-ins and any of its own.
func orgRoles(ctx context.Context, client *cliapi.Client, orgID string) ([]orgRole, error) {
	var body struct {
		Roles []orgRole `json:"roles"`
	}
	err := client.Do(ctx, http.MethodGet, "/api/v1/organizations/"+orgID+"/roles", nil, &body)
	return body.Roles, err
}

// knownRole refuses a role the organisation does not have, before anything is sent.
//
// Checked here because the control plane answers an unknown role with a bare 500 — "the
// request could not be completed" — and nothing changes, so the person typing has no way to
// tell a typo from a broken deployment. A caller who may not list roles is let through to
// the control plane, which decides; a check that refused them would be inventing a rule.
func knownRole(ctx context.Context, client *cliapi.Client, orgID, slug string) error {
	roles, err := orgRoles(ctx, client, orgID)
	var apiErr *cliapi.Error
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
		return nil
	}
	if err != nil {
		return err
	}
	return checkRole(roles, slug)
}

// checkRole says whether slug is one of roles, and names the ones there are when it is not.
func checkRole(roles []orgRole, slug string) error {
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		if r.Slug == slug {
			return nil
		}
		names = append(names, r.Slug)
	}
	return fmt.Errorf("no role called %q here; this organisation grants %s", slug, strings.Join(names, ", "))
}

// where says what a binding reaches, in the words somebody would use.
func (b roleBinding) where() string {
	if b.Scope == "network" {
		return "in " + b.Network
	}
	return "across the organisation"
}

// myOrganization is the organisation the stored credential acts in.
//
// Asked of the control plane rather than kept in the credentials file: a person belongs to
// exactly one, and the answer comes from the same place that decides what they may do.
func myOrganization(ctx context.Context, client *cliapi.Client) (string, error) {
	var me struct {
		OrganizationID string `json:"organization_id"`
	}
	if err := client.Do(ctx, http.MethodGet, "/api/v1/me", nil, &me); err != nil {
		return "", err
	}
	if me.OrganizationID == "" {
		return "", errors.New("this credential belongs to no organisation, so it has nobody to administer")
	}
	return me.OrganizationID, nil
}

// orgUsers reads everyone in an organisation.
func orgUsers(ctx context.Context, client *cliapi.Client, orgID string) ([]orgUser, error) {
	var body struct {
		Users []orgUser `json:"users"`
	}
	err := client.Do(ctx, http.MethodGet, "/api/v1/organizations/"+orgID+"/users", nil, &body)
	return body.Users, err
}

// findUser resolves an email address or a user id.
//
// An address because that is how people know each other and what every other place a person
// appears here shows. It cannot be ambiguous: addresses are unique within an organisation,
// and the case somebody typed one in is not a second fact about it.
func findUser(users []orgUser, want string) (orgUser, error) {
	for _, u := range users {
		if u.ID == want {
			return u, nil
		}
	}
	for _, u := range users {
		if strings.EqualFold(u.Email, want) {
			return u, nil
		}
	}
	return orgUser{}, fmt.Errorf("nobody in this organisation is %q", want)
}

// userBindings reads the roles one person holds.
func userBindings(ctx context.Context, client *cliapi.Client, orgID, userID string) ([]roleBinding, error) {
	var body struct {
		Roles []roleBinding `json:"roles"`
	}
	err := client.Do(ctx, http.MethodGet,
		"/api/v1/organizations/"+orgID+"/users/"+userID+"/roles", nil, &body)
	return body.Roles, err
}

// resolveUser is the common front of every verb that names a person: who is signed in, which
// organisation that is, and who the argument means within it.
func resolveUser(ctx context.Context, want string) (*cliapi.Client, clicred.Credential, string, orgUser, error) {
	client, cred, err := signedIn()
	if err != nil {
		return nil, cred, "", orgUser{}, err
	}
	orgID, err := myOrganization(ctx, client)
	if err != nil {
		return nil, cred, "", orgUser{}, err
	}
	users, err := orgUsers(ctx, client, orgID)
	if err != nil {
		return nil, cred, "", orgUser{}, err
	}
	target, err := findUser(users, want)
	return client, cred, orgID, target, err
}

func cmdUserList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp user list", flag.ContinueOnError)
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	client, cred, err := signedIn()
	if err != nil {
		return err
	}
	orgID, err := myOrganization(ctx, client)
	if err != nil {
		return err
	}
	users, err := orgUsers(ctx, client, orgID)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("Nobody has an account in this organisation.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "\tEMAIL\tNAME\tSTATE\tSINCE")
	marked := false
	for _, u := range users {
		// Yourself, marked, because suspending or removing that row is the one thing here
		// that takes away the credential this command is running on.
		mark := " "
		if strings.EqualFold(u.Email, cred.Email) {
			mark, marked = "*", true
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			mark, u.Email, orDash(u.Name), userState(u), u.CreatedAt.Format("2006-01-02"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if marked {
		fmt.Println("\n* is you.")
	}
	return nil
}

func userState(u orgUser) string {
	if u.Suspended {
		return "suspended"
	}
	return "active"
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func cmdUserShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp user show", flag.ContinueOnError)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, _, orgID, target, err := resolveUser(ctx, rest[0])
	if err != nil {
		return err
	}

	fmt.Printf("%s\n", target.Email)
	fmt.Printf("  name     %s\n", orDash(target.Name))
	fmt.Printf("  state    %s\n", userState(target))
	fmt.Printf("  since    %s\n", target.CreatedAt.Format(time.RFC3339))
	fmt.Printf("  id       %s\n", target.ID)

	bindings, err := userBindings(ctx, client, orgID, target.ID)
	if err != nil {
		// Who somebody is and what they may do are separate permissions, so a person who
		// may read the first and not the second still gets the first. The refusal is shown
		// rather than swallowed: an empty list of roles would read as "holds none".
		fmt.Printf("  roles    not shown: %v\n", err)
		return nil
	}
	if len(bindings) == 0 {
		// Possible, and worth saying plainly: an account that holds no role can sign in and
		// do nothing at all, which looks from the inside like a broken deployment.
		fmt.Println("  roles    none, so they can sign in and do nothing")
		return nil
	}
	fmt.Println("  roles")
	for _, b := range bindings {
		fmt.Printf("    %-14s %s\n", b.Role, b.where())
	}
	return nil
}

func cmdUserCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp user create", flag.ContinueOnError)
	name := fs.String("name", "", "What people read")
	role := fs.String("role", "", "Granted across the organisation; 'meshp role list' shows them")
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
	if *role != "" {
		// Asked rather than compiled in: an organisation can define roles of its own.
		if err := knownRole(ctx, client, orgID, *role); err != nil {
			return err
		}
	}

	password, err := newPassword(fmt.Sprintf("Password for %s", rest[0]))
	if err != nil {
		return err
	}

	body := map[string]any{"email": rest[0], "name": *name, "password": password, "role": *role}
	var out struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := client.Do(ctx, http.MethodPost, "/api/v1/organizations/"+orgID+"/users", body, &out); err != nil {
		return err
	}
	// The role that was granted, said rather than left to be discovered. Without --role it is
	// decided by the control plane — administrator, or owner for the first person in an
	// organisation — and a person who meant to add a reader should see that they did not.
	fmt.Printf("Created %s, who holds %s across the organisation.\n", out.Email, out.Role)
	fmt.Println("Give them the password. They can change it with 'meshp user password' once signed in.")
	return nil
}

func cmdUserSuspend(ctx context.Context, args []string) error {
	return setSuspended(ctx, "suspend", true, args)
}

func cmdUserUnsuspend(ctx context.Context, args []string) error {
	return setSuspended(ctx, "unsuspend", false, args)
}

func setSuspended(ctx context.Context, name string, suspend bool, args []string) error {
	fs := flag.NewFlagSet("meshp user "+name, flag.ContinueOnError)
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, cred, orgID, target, err := resolveUser(ctx, rest[0])
	if err != nil {
		return err
	}
	if target.Suspended == suspend {
		fmt.Printf("%s is already %s.\n", target.Email, userState(target))
		return nil
	}

	self := strings.EqualFold(target.Email, cred.Email)
	if suspend {
		question := fmt.Sprintf("Suspend %s? Every session they hold ends now, and every API token "+
			"they own stops working until they are let back in.", target.Email)
		if self {
			question = "That is you. Suspending yourself stops the credential this command runs on, " +
				"and somebody else will have to let you back in. Continue?"
		}
		if err := confirm(*yes, question); err != nil {
			return err
		}
	}

	body := map[string]any{"suspended": suspend}
	if err := client.Do(ctx, http.MethodPut,
		"/api/v1/organizations/"+orgID+"/users/"+target.ID+"/suspended", body, nil); err != nil {
		return err
	}
	if !suspend {
		fmt.Printf("%s can sign in again, and their API tokens work again.\n", target.Email)
		return nil
	}
	fmt.Printf("Suspended %s. Their sessions have ended and their tokens are refused.\n", target.Email)
	if self {
		return forgetSelf()
	}
	return nil
}

func cmdUserRemove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp user remove", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, cred, orgID, target, err := resolveUser(ctx, rest[0])
	if err != nil {
		return err
	}

	// The address is said to be spent because it is, and nobody would guess it: the account
	// is kept, marked deleted, so the audit trail still names somebody — and reusing the
	// address would attach that trail to a different person (queries/users.sql).
	question := fmt.Sprintf("Remove %s? They can no longer sign in, their tokens stop working, "+
		"and the address cannot be given to a new account here.", target.Email)
	self := strings.EqualFold(target.Email, cred.Email)
	if self {
		question = "That is you. Removing your own account ends the credential this command runs on, " +
			"and cannot be undone. Continue?"
	}
	if err := confirm(*yes, question); err != nil {
		return err
	}
	if err := client.Do(ctx, http.MethodDelete,
		"/api/v1/organizations/"+orgID+"/users/"+target.ID, nil, nil); err != nil {
		return err
	}
	fmt.Printf("Removed %s. The audit trail keeps what they did.\n", target.Email)
	if self {
		return forgetSelf()
	}
	return nil
}

// forgetSelf drops the local credential after somebody has taken their own account away.
//
// The token is refused from the next request on, and leaving it here would make the next
// command fail with a refusal rather than with "not signed in" — the same reasoning `meshp
// token revoke` applies to the token it is running on.
func forgetSelf() error {
	if err := clicred.Forget(); err != nil {
		return fmt.Errorf("done, but the local credential could not be removed: %w", err)
	}
	fmt.Println("Signed out here, since the credential no longer works.")
	return nil
}

func cmdUserPassword(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp user password", flag.ContinueOnError)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	switch len(rest) {
	case 0:
		return changeOwnPassword(ctx)
	case 1:
	default:
		return usageError(fs)
	}

	// Somebody else's: the administrative half of ADR-0024 §6. No email is required to run
	// meshp, so a forgotten password is replaced by an administrator rather than reset by a
	// link from a mail server this deployment may not have.
	client, _, orgID, target, err := resolveUser(ctx, rest[0])
	if err != nil {
		return err
	}
	password, err := newPassword(fmt.Sprintf("New password for %s", target.Email))
	if err != nil {
		return err
	}
	body := map[string]any{"password": password}
	if err := client.Do(ctx, http.MethodPut,
		"/api/v1/organizations/"+orgID+"/users/"+target.ID+"/password", body, nil); err != nil {
		return err
	}
	fmt.Printf("Set the password for %s. Every session they held has ended; their API tokens are unaffected.\n",
		target.Email)
	return nil
}

// changeOwnPassword is the one change a person makes to their own account.
//
// It signs in with a password, as `meshp token` does, because the control plane refuses a
// token here — "an API token cannot change its owner's password" — and asks for the current
// password even of a signed-in session, so that a laptop left unlocked is not enough to take
// an account over.
func changeOwnPassword(ctx context.Context) error {
	cred, err := clicred.Load()
	if errors.Is(err, clicred.ErrNotSignedIn) {
		return errors.New("not signed in; run 'meshp login'")
	}
	if err != nil {
		return err
	}
	if cred.Email == "" {
		return errors.New("this credential does not say whose it is; name the account: meshp user password <email>")
	}
	client, err := cliapi.New(cred.ControlURL, "")
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Changing the password for %s.\n", cred.Email)
	current, err := askForPassword("the control plane will not let a token change a password, so this has no scripted form")
	if err != nil {
		return err
	}
	sess, err := openSession(ctx, client, cred.Email, current)
	if err != nil {
		return err
	}
	// Best effort: changing a password ends every session the person holds, this one
	// included, so by the time this runs there is usually nothing left to close.
	defer func() { _ = sess.close(ctx) }()

	replacement, err := newPassword("New password")
	if err != nil {
		return err
	}
	body := map[string]any{"current_password": current, "new_password": replacement}
	if err := sess.client.DoWithCookie(ctx, http.MethodPost, "/api/v1/me/password", sess.cookie, body, nil); err != nil {
		return err
	}
	fmt.Println("Changed. Every session you held has ended, in every browser.")
	fmt.Println("API tokens are not sessions and keep working, including this machine's; 'meshp token' manages them.")
	return nil
}

// newPassword reads a password being set, rather than one being checked.
//
// On a terminal it is asked for twice without echo, because a typo in a password being set is
// discovered later by somebody who then has nothing to sign in with. Anywhere else it reads
// one line, so a provisioning script can pipe one in — the same choice `meshp-control
// --bootstrap` makes — and never takes it from a flag, where it would sit in shell history and
// in the output of ps.
func newPassword(label string) (string, error) {
	return readNewPassword(os.Stdin, os.Stderr, label)
}

func readNewPassword(in *os.File, out io.Writer, label string) (string, error) {
	if term.IsTerminal(int(in.Fd())) {
		ask := func(prompt string) (string, error) {
			_, _ = fmt.Fprintf(out, "%s: ", prompt)
			typed, err := term.ReadPassword(int(in.Fd()))
			_, _ = fmt.Fprintln(out)
			return string(typed), err
		}
		first, err := ask(label)
		if err != nil {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		second, err := ask("Again")
		if err != nil {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		if first != second {
			return "", errors.New("those did not match; nothing was changed")
		}
		return first, nil
	}
	return firstLine(in)
}

// firstLine is the first line of a pipe, without its line ending.
//
// Only the first. Reading everything would turn a script that echoes the password twice — as
// the terminal asks for it — into a password with a newline in the middle, which nobody can
// then type.
func firstLine(in io.Reader) (string, error) {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the password: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("no password given; run this on a terminal, or pipe one in")
	}
	return line, nil
}
