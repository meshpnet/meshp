package main

import (
	"context"
	"strings"
	"testing"
)

// The same role can be held across the organisation and again in one network, and those are
// two grants. Which one a revoke means is decided by --network exactly as it was when the
// grant was made, so a narrowed grant is never taken away by a command that did not name it.
func TestFindBindingTellsAnOrganisationWideGrantFromANarrowedOne(t *testing.T) {
	held := []roleBinding{
		{ID: "b-net", Role: "operator", Scope: "network", NetworkID: "n-1", Network: "branch"},
		{ID: "b-org", Role: "operator", Scope: "organization"},
		{ID: "b-other", Role: "reader", Scope: "network", NetworkID: "n-2", Network: "hq"},
	}

	got, err := findBinding(held, "operator", "")
	if err != nil || got.ID != "b-org" {
		t.Errorf("without a network: %s, %v; want the organisation-wide grant", got.ID, err)
	}
	got, err = findBinding(held, "operator", "n-1")
	if err != nil || got.ID != "b-net" {
		t.Errorf("with a network: %s, %v; want the grant narrowed to it", got.ID, err)
	}
}

func TestFindBindingNeverReachesForAGrantThatWasNotNamed(t *testing.T) {
	held := []roleBinding{
		{ID: "b-net", Role: "operator", Scope: "network", NetworkID: "n-1", Network: "branch"},
	}
	// Held only in a network, and asked for organisation-wide: refused, not resolved to the
	// one that exists.
	_, err := findBinding(held, "operator", "")
	if err == nil {
		t.Fatal("an organisation-wide revoke took away a grant narrowed to one network")
	}
	// And the refusal says what they do hold, which is what tells somebody to add --network.
	if !strings.Contains(err.Error(), "operator in branch") {
		t.Errorf("the refusal does not say what is held: %v", err)
	}

	if _, err := findBinding(held, "operator", "n-9"); err == nil {
		t.Error("a grant in one network matched a revoke naming another")
	}
	if _, err := findBinding(held, "reader", "n-1"); err == nil {
		t.Error("a different role in the right network matched")
	}
}

func TestFindBindingSaysWhenSomebodyHoldsNothing(t *testing.T) {
	_, err := findBinding(nil, "operator", "")
	if err == nil || !strings.Contains(err.Error(), "no roles") {
		t.Errorf("want an error saying they hold no roles, got %v", err)
	}
}

// Without --network a grant reaches the organisation, and the scope is said in words rather
// than left as an absence — and nothing is asked of the control plane to say it.
func TestAGrantWithNoNetworkIsTheOrganisation(t *testing.T) {
	scope, id, err := grantScope(context.Background(), nil, "")
	if err != nil {
		t.Fatalf("grantScope: %v", err)
	}
	if scope != "across the organisation" || id != "" {
		t.Errorf("got %q, %q", scope, id)
	}
}

func TestAGrantNarrowedToANetworkNamesIt(t *testing.T) {
	client := networksServing(t,
		network{ID: "n-1", Slug: "hq", OrganizationSlug: "acme"},
		network{ID: "n-2", Slug: "branch", OrganizationSlug: "acme"})
	scope, id, err := grantScope(context.Background(), client, "branch")
	if err != nil {
		t.Fatalf("grantScope: %v", err)
	}
	if scope != "in acme/branch" || id != "n-2" {
		t.Errorf("got %q, %q", scope, id)
	}
}
