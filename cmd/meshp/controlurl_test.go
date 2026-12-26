package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meshpnet/meshp/internal/controlurl"
)

// A mistyped address is reported by the command that was mistyped, before the daemon is asked
// anything — the same order join keeps. The socket here does not exist, so reaching it would
// come back as "meshpd is not running", which is the wrong thing to tell somebody who typed
// http:// in front of a public host name.
func TestSetControlURLChecksTheAddressBeforeAskingTheDaemon(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no.sock")

	err := cmdSetControlURL(t.Context(), []string{"http://control.example.com", "--socket", missing})
	if !errors.Is(err, controlurl.ErrInvalid) {
		t.Fatalf("set-control-url with a plaintext remote address = %v, want the controlurl refusal", err)
	}

	err = cmdSetControlURL(t.Context(), []string{"https://control.example.com", "--network", "hq", "--socket", missing})
	if err == nil || !strings.Contains(err.Error(), "not a network id") {
		t.Errorf("a network that is not an id = %v", err)
	}

	// And a well-formed request does reach for the daemon, so the two refusals above are the
	// checks rather than the absence of a daemon.
	err = cmdSetControlURL(t.Context(), []string{"https://control.example.com", "--socket", missing})
	if err == nil || !strings.Contains(err.Error(), "meshpd is not running") {
		t.Errorf("a good address with no daemon = %v, want to be told meshpd is not running", err)
	}
}
