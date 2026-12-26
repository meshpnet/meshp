package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/meshpnet/meshp/internal/controlurl"
)

// Unset is the default and announces nothing. An address is held to the rule every agent will
// hold it to, here, where the person who typed it is looking — a fleet refusing the same typo
// one device at a time would look like a move nothing made.
func TestAnAnnouncedAddressIsCheckedWhereItIsWritten(t *testing.T) {
	for _, unset := range []string{"", "   "} {
		got, err := announcedControlURL(unset)
		if err != nil || got != "" {
			t.Errorf("announcedControlURL(%q) = %q, %v; unset must announce nothing", unset, got, err)
		}
	}

	got, err := announcedControlURL("https://control.example.com/")
	if err != nil || got != "https://control.example.com" {
		t.Errorf("a good address came back as %q, %v; want it normalised as agents will", got, err)
	}

	_, err = announcedControlURL("http://control.example.com")
	if !errors.Is(err, controlurl.ErrInvalid) {
		t.Fatalf("plaintext to a remote host was accepted: %v", err)
	}
	if !strings.Contains(err.Error(), "MESHP_ANNOUNCE_CONTROL_URL") {
		t.Errorf("the refusal does not name the setting to fix: %v", err)
	}
}
