package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	dbgen "github.com/meshpnet/meshp/internal/store/gen"
)

func (s seeded) stateVersion(t *testing.T) int64 {
	t.Helper()
	var v int64
	if err := s.pool.QueryRow(testContext(t), `SELECT state_version FROM networks WHERE id = $1`, s.netID).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (s seeded) dnsChangesAt(t *testing.T, version int64) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(testContext(t),
		`SELECT count(*) FROM state_changes WHERE network_id = $1 AND version = $2 AND kind = 'dns'`,
		s.netID, version).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Adding a name and removing it each move the network's version and say why. One without the
// other reaches nobody: a version with no change behind it is a delta with nothing in it, which
// every device acknowledges.
func TestARecordReachesTheNetworkWhenItIsAddedAndWhenItIsRemoved(t *testing.T) {
	s, _ := seedNetwork(t)
	ctx := testContext(t)
	before := s.stateVersion(t)

	record, err := s.CreateDNSRecord(ctx, CreateDNSRecordRequest{
		NetworkID: s.netID, NetworkSlug: "hq", Suffix: "hq.mesh",
		Name: " Printer ", Type: "a", Value: "192.168.10.5",
	})
	if err != nil {
		t.Fatalf("CreateDNSRecord: %v", err)
	}
	if record.Name != "printer" || record.Type != "A" || record.TTL <= 0 {
		t.Errorf("stored as %+v, want a lower-case name, an upper-case type and a default TTL", record)
	}
	added := s.stateVersion(t)
	if added <= before || s.dnsChangesAt(t, added) != 1 {
		t.Errorf("adding a record moved the version %d to %d with %d changes recorded", before, added, s.dnsChangesAt(t, added))
	}

	if _, err := s.CreateDNSRecord(ctx, CreateDNSRecordRequest{
		NetworkID: s.netID, Suffix: "hq.mesh", Name: "printer", Type: "A", Value: "192.168.10.5",
	}); !errors.Is(err, ErrRecordExists) {
		t.Errorf("the same record again: %v, want ErrRecordExists", err)
	}
	if got := s.stateVersion(t); got != added {
		t.Errorf("a refused record moved the version to %d", got)
	}

	// From another network it reads as absent, and stays.
	if err := s.DeleteDNSRecord(ctx, uuid.New(), record.ID); !errors.Is(err, ErrNoSuchRecord) {
		t.Errorf("deleting it from another network: %v, want ErrNoSuchRecord", err)
	}
	if records, err := s.ListDNSRecords(ctx, s.netID); err != nil || len(records) != 1 || records[0] != record {
		t.Fatalf("the network holds %+v (err %v), want the one record", records, err)
	}

	if err := s.DeleteDNSRecord(ctx, s.netID, record.ID); err != nil {
		t.Fatalf("DeleteDNSRecord: %v", err)
	}
	removed := s.stateVersion(t)
	if removed <= added || s.dnsChangesAt(t, removed) != 1 {
		t.Errorf("removing it moved the version %d to %d with %d changes recorded", added, removed, s.dnsChangesAt(t, removed))
	}
	if records, err := s.ListDNSRecords(ctx, s.netID); err != nil || len(records) != 0 {
		t.Errorf("after removing it the network holds %+v (err %v)", records, err)
	}
}

// A record no device could use is refused where it was typed. Stored, it would arrive
// everywhere and do nothing, and only a device's log would say so.
func TestARecordNoDeviceCouldUseIsRefused(t *testing.T) {
	s, addDevice := seedNetwork(t)
	ctx := testContext(t)
	addDevice() // answers to device-1

	for _, tc := range []struct{ name, label, kind, value string }{
		{"not a label", "two words", "A", "192.0.2.1"},
		{"a type nothing serves", "www", "CNAME", "192.0.2.1"},
		{"not an address", "www", "A", "printer.example"},
		{"an IPv6 address in an A record", "www", "A", "2001:db8::1"},
		{"an IPv4 address in an AAAA record", "www", "AAAA", "192.0.2.1"},
		{"a name a device already answers to", "device-1", "A", "192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CreateDNSRecord(ctx, CreateDNSRecordRequest{
				NetworkID: s.netID, Suffix: "hq.mesh", Name: tc.label, Type: tc.kind, Value: tc.value,
			})
			var refused *InvalidError
			if !errors.As(err, &refused) || refused.Error() == "" {
				t.Errorf("got %v, want a refusal saying why", err)
			}
		})
	}
	if records, err := s.ListDNSRecords(ctx, s.netID); err != nil || len(records) != 0 {
		t.Errorf("a refused record is stored: %+v (err %v)", records, err)
	}
}

// A version with nothing to say about it is refused rather than sent out empty.
func TestAVersionCannotMoveWithoutAReason(t *testing.T) {
	s, _ := seedNetwork(t)
	before := s.stateVersion(t)
	err := s.InTx(testContext(t), func(q *dbgen.Queries) error {
		_, err := BumpVersion(testContext(t), q, s.netID)
		return err
	})
	if err == nil || s.stateVersion(t) != before {
		t.Errorf("err=%v, version %d to %d", err, before, s.stateVersion(t))
	}
}
