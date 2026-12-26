//go:build darwin || windows

package wglink

import (
	"net"
	"testing"
)

// freeUDPPort returns a UDP port nothing on this machine is using.
//
// The tests here used to name their ports, and the ones they named, 51898 and 51899, are
// inside the range macOS and Windows hand out to anybody who asks for a socket without
// saying which. So now and then the runner had already given one away, and a test about
// configuring a tunnel failed with "address already in use".
//
// Letting go of the port before the tunnel takes it leaves a gap somebody else could step
// into. It is far smaller than the gap a constant leaves, because a constant is wrong for as
// long as the other socket lives.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatalf("finding a free UDP port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
		t.Fatalf("releasing UDP port %d: %v", port, err)
	}
	return port
}
