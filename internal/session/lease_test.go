package session

import (
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/store"
	"github.com/meshpnet/meshp/internal/testdb"
	"github.com/meshpnet/meshp/migrations"
)

// anotherReplica is a second control plane's view of the database: a pool of its own, which
// goes on working when the first one's does not.
func (f *fixture) anotherReplica() *store.Store {
	f.t.Helper()
	st, err := store.Open(f.ctx, store.DefaultConfig(testdb.URL(f.t, "session")), migrations.FS, nil)
	if err != nil {
		f.t.Fatalf("opening a second replica's store: %v", err)
	}
	f.t.Cleanup(st.Close)
	return st
}

// readsAsConnected asks what the overview asks, of the replica given. That replica holds no
// session of this device's, so the database is all it has to go on.
func (f *fixture) readsAsConnected(st *store.Store, d device) bool {
	f.t.Helper()
	overview, err := st.NetworkOverview(f.ctx, f.netID, 0)
	if err != nil {
		f.t.Fatalf("reading the overview: %v", err)
	}
	for _, got := range overview.Devices {
		if got.MembershipID == d.membershipID {
			return got.ConnectedSince != nil
		}
	}
	f.t.Fatalf("membership %s is not in the overview", d.membershipID)
	return false
}

// A control plane that stops without ending its sessions does not leave their devices reading as
// connected (#251).
//
// What a crashed replica does to the database is nothing: no renewal, and no teardown. Closing
// its pool has exactly that effect while leaving the rest of this process alive to watch, and
// the row is checked at the end to prove no teardown got through — otherwise this would pass
// for the reason the bug report says is not enough.
func TestAControlPlaneThatDiesDoesNotLeaveItsDevicesConnected(t *testing.T) {
	f := newFixture(t, withLiveness(testLivenessInterval, testLivenessTimeout))
	alice := f.enrolDevice("alice")
	other := f.anotherReplica()

	conn := f.openRawSession(alice)
	defer func() { _ = conn.CloseNow() }()
	if !f.readsAsConnected(other, alice) {
		t.Fatal("a device connected to one replica reads as disconnected on the other")
	}

	f.store.Close()
	died := time.Now()

	deadline := died.Add(testLivenessBound + boundSlack)
	for f.readsAsConnected(other, alice) {
		if time.Now().After(deadline) {
			t.Fatalf("still connected %s after its control plane died; the bound is %s",
				time.Since(died).Round(time.Millisecond), testLivenessBound)
		}
		time.Sleep(10 * time.Millisecond)
	}

	var leftBehind bool
	if err := other.Pool().QueryRow(f.ctx,
		`SELECT connected_since IS NOT NULL AND control_session_id IS NOT NULL
		 FROM membership_state WHERE membership_id = $1`, alice.membershipID).Scan(&leftBehind); err != nil {
		t.Fatal(err)
	}
	if !leftBehind {
		t.Error("the dead replica's teardown reached the database, so this did not test the lease")
	}
}

// The other way a lease can be wrong: a device that is there, reading as gone.
//
// Watched from a replica that is not holding the session, through more than two whole leases, so
// it holds only if the renewals are being written. The timeout is long against the interval so
// that a slow machine running this does not look like a slow agent.
func TestAConnectedDevicesLeaseIsRenewed(t *testing.T) {
	const interval, timeout = 100 * time.Millisecond, 1400 * time.Millisecond
	f := newFixture(t, withLiveness(interval, timeout))
	alice := f.enrolDevice("alice")
	other := f.anotherReplica()

	applier, cancel := f.connect(alice, 0)
	defer cancel()
	select {
	case <-applier.applied:
	case <-time.After(15 * time.Second):
		t.Fatal("no state was delivered")
	}
	waitFor(t, "the device to read as connected", func() bool { return f.readsAsConnected(other, alice) })

	for start := time.Now(); time.Since(start) < 5*(interval+timeout)/2; time.Sleep(20 * time.Millisecond) {
		if !f.readsAsConnected(other, alice) {
			t.Fatalf("a working device read as disconnected on another replica after %s",
				time.Since(start).Round(time.Millisecond))
		}
	}
}
