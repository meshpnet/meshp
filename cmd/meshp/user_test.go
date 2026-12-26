package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/meshpnet/meshp/internal/cliapi"
)

func TestFindUserTakesAnAddressOrAnId(t *testing.T) {
	users := []orgUser{
		{ID: "u-1", Email: "alice@example.com"},
		{ID: "u-2", Email: "bob@example.com"},
	}
	// The case somebody typed an address in is not a second fact about it; the control
	// plane stores them lower-cased.
	for _, want := range []string{"bob@example.com", "Bob@Example.COM", "u-2"} {
		got, err := findUser(users, want)
		if err != nil {
			t.Fatalf("findUser(%q): %v", want, err)
		}
		if got.ID != "u-2" {
			t.Errorf("findUser(%q) = %s, want u-2", want, got.ID)
		}
	}
}

// An id is matched before an address, so the one being addressed is the one acted on even
// if somebody's address happens to look like another person's id.
func TestFindUserPrefersAnIdOverAnAddress(t *testing.T) {
	users := []orgUser{
		{ID: "x@example.com", Email: "first@example.com"},
		{ID: "u-2", Email: "x@example.com"},
	}
	got, err := findUser(users, "x@example.com")
	if err != nil {
		t.Fatalf("findUser: %v", err)
	}
	if got.Email != "first@example.com" {
		t.Errorf("resolved to %s, want the person whose id that is", got.Email)
	}
}

func TestFindUserSaysWhoIsNotThere(t *testing.T) {
	_, err := findUser([]orgUser{{Email: "alice@example.com"}}, "carol@example.com")
	if err == nil || !strings.Contains(err.Error(), "carol@example.com") {
		t.Errorf("want an error naming who was asked for, got %v", err)
	}
}

// The control plane answers an unknown role with a bare 500 and creates nothing, so this is
// the only place a typo in --role can be explained.
func TestCheckRoleRefusesOneThatDoesNotExistAndSaysWhichDo(t *testing.T) {
	roles := []orgRole{{Slug: "reader"}, {Slug: "operator"}, {Slug: "owner"}}
	if err := checkRole(roles, "operator"); err != nil {
		t.Errorf("a role that exists was refused: %v", err)
	}
	err := checkRole(roles, "admin")
	if err == nil {
		t.Fatal("a role that does not exist was accepted")
	}
	for _, want := range []string{`"admin"`, "reader, operator, owner"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %s: %v", want, err)
		}
	}
}

// Somebody who may create accounts and may not list roles is not refused here: whether they
// may name a role is the control plane's to decide, and a client-side check that blocked them
// would be a rule nobody wrote.
func TestKnownRoleDefersToTheControlPlaneWhenRolesCannotBeRead(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "forbidden", "message": "this needs organization.roles.read",
		})
	}))
	defer ts.Close()
	client, err := cliapi.New(ts.URL, "a-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := knownRole(context.Background(), client, "org", "anything"); err != nil {
		t.Errorf("a refusal to list roles became a refusal to create: %v", err)
	}
}

// Only the first line. A script that echoes the password twice, as the terminal asks for it,
// must not set a password with a newline in the middle that nobody could then type — which
// is what reading the whole of standard input does.
func TestAPipedPasswordIsTheFirstLineOnly(t *testing.T) {
	got, err := firstLine(strings.NewReader("a long passphrase\r\na long passphrase\n"))
	if err != nil {
		t.Fatalf("firstLine: %v", err)
	}
	if got != "a long passphrase" {
		t.Errorf("read %q", got)
	}

	got, err = firstLine(strings.NewReader("no newline at the end"))
	if err != nil || got != "no newline at the end" {
		t.Errorf("a final line without a newline: %q, %v", got, err)
	}

	if _, err := firstLine(strings.NewReader("\n")); err == nil {
		t.Error("an empty password was accepted")
	}
}

func TestABindingSaysWhatItReaches(t *testing.T) {
	if got := (roleBinding{Scope: "organization"}).where(); got != "across the organisation" {
		t.Errorf("organisation-wide = %q", got)
	}
	if got := (roleBinding{Scope: "network", Network: "branch"}).where(); got != "in branch" {
		t.Errorf("narrowed = %q", got)
	}
}
