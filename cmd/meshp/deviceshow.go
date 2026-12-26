package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// `meshp device show`: one device as the overview sees it.
//
// The overview rather than the devices list, because the list says what a device is and the
// overview says how it is — connected or not, which configuration it has applied, what it
// reported it could not apply — and the second is what somebody opening one device during an
// incident came for. The list is still read first, because the overview carries a bounded
// number of devices and the list carries all of them.

// overviewDevice is one device in GET /networks/{id}/overview.
type overviewDevice struct {
	MembershipID    string     `json:"membership_id"`
	DeviceID        string     `json:"device_id"`
	DeviceName      string     `json:"device_name"`
	State           string     `json:"state"`
	JoinedAt        time.Time  `json:"joined_at"`
	AddressV4       string     `json:"address_v4"`
	AddressV6       string     `json:"address_v6"`
	RevokedAt       *time.Time `json:"revoked_at"`
	Connected       bool       `json:"connected"`
	ConnectedSince  *time.Time `json:"connected_since"`
	LastAckAt       *time.Time `json:"last_ack_at"`
	AppliedVersion  int64      `json:"applied_version"`
	ReportedVersion *int64     `json:"reported_version"`
	ReportedBy      string     `json:"reported_by"`
	Unapplied       []string   `json:"unapplied_components"`
	Tunnel          *struct {
		ReportedAt time.Time `json:"reported_at"`
		Peers      int       `json:"peers"`
		Handshaked int       `json:"handshaked"`
		Talking    int       `json:"talking"`
		Relayed    int       `json:"relayed"`
	} `json:"tunnel"`
	Faults []struct {
		Message string `json:"message"`
	} `json:"faults"`
}

// networkOverview is the parts of the overview `device show` reads.
type networkOverview struct {
	Network struct {
		StateVersion int64 `json:"state_version"`
	} `json:"network"`
	Devices          []overviewDevice `json:"devices"`
	DevicesTruncated bool             `json:"devices_truncated"`
	RouteGroups      []struct {
		Slug        string       `json:"slug"`
		Advertisers []advertiser `json:"advertisers"`
	} `json:"route_groups"`
}

func cmdDeviceShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp device show", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, cred, err := signedIn()
	if err != nil {
		return err
	}
	net, err := chooseNetwork(ctx, client, *wantNetwork, cred.Network)
	if err != nil {
		return err
	}
	devices, err := listDevices(ctx, client, net.ID)
	if err != nil {
		return err
	}
	target, err := findDevice(devices, rest[0])
	if err != nil {
		return err
	}

	// As many devices as the overview will give, so that a device in a large network is not
	// missed because it sorted past the default page.
	var overview networkOverview
	if err := client.Do(ctx, http.MethodGet,
		"/api/v1/networks/"+net.ID+"/overview?devices=5000", nil, &overview); err != nil {
		return err
	}
	for _, line := range describeDevice(target, net, overview) {
		fmt.Println(line)
	}
	return nil
}

// describeDevice renders one device, in the order somebody reads it during an incident:
// whether it is talking, whether it is current, what is wrong, and what it carries.
func describeDevice(m membership, net network, o networkOverview) []string {
	lines := []string{fmt.Sprintf("%s  in %s", m.DeviceName, net.qualified())}
	add := func(label, format string, args ...any) {
		lines = append(lines, fmt.Sprintf("  %-10s  %s", label, fmt.Sprintf(format, args...)))
	}

	var d *overviewDevice
	for i := range o.Devices {
		if o.Devices[i].MembershipID == m.MembershipID {
			d = &o.Devices[i]
		}
	}

	add("state", "%s", m.State)
	addresses := strings.Join(nonEmpty(m.AddressV4, m.AddressV6), ", ")
	add("address", "%s", orDash(addresses))
	add("joined", "%s", m.JoinedAt.Format(time.RFC3339))
	if m.RevokedAt != nil {
		add("revoked", "%s", m.RevokedAt.Format(time.RFC3339))
	}

	if d == nil {
		// Said rather than left out: the lines below are the ones somebody came for, and
		// their absence would read as a device with nothing to report.
		lines = append(lines, "", "The overview does not include this device"+
			truncatedNote(o.DevicesTruncated)+", so whether it is connected cannot be shown.")
		return append(lines, identity(m)...)
	}

	switch {
	case d.Connected && d.ConnectedSince != nil:
		add("control", "connected since %s", d.ConnectedSince.Format(time.RFC3339))
	case d.Connected:
		add("control", "connected")
	case d.LastAckAt != nil:
		add("control", "not connected; last heard from %s", d.LastAckAt.Format(time.RFC3339))
	default:
		// Enrolled and never heard from, which is usually an installation that did not
		// finish rather than a device that has gone away — a different thing to go and fix.
		add("control", "never connected")
	}

	// Behind is worth saying in words: a number beside another number is a subtraction
	// somebody has to do while something is broken.
	applied := fmt.Sprintf("version %d of %d", d.AppliedVersion, o.Network.StateVersion)
	if d.AppliedVersion < o.Network.StateVersion && m.State == "active" {
		applied += fmt.Sprintf(", %d behind", o.Network.StateVersion-d.AppliedVersion)
	}
	if d.ReportedVersion != nil && *d.ReportedVersion != d.AppliedVersion {
		applied += fmt.Sprintf("; the device itself says %d", *d.ReportedVersion)
	}
	add("applied", "%s", applied)

	switch {
	case d.Tunnel != nil:
		add("tunnel", "%d peers, %d handshaked, %d talking, %d relayed (as of %s)",
			d.Tunnel.Peers, d.Tunnel.Handshaked, d.Tunnel.Talking, d.Tunnel.Relayed,
			d.Tunnel.ReportedAt.Format(time.RFC3339))
	case d.ReportedBy == "another_replica":
		// The control plane says why there is no detail, and so does this: the device is
		// talking to the replica next door, which is not the same as having said nothing.
		add("tunnel", "reported to another replica of the control plane")
	}

	if len(d.Faults) == 0 {
		add("faults", "none")
	}
	for _, f := range d.Faults {
		add("fault", "%s", f.Message)
	}

	for _, g := range o.RouteGroups {
		for _, a := range g.Advertisers {
			if a.MembershipID == m.MembershipID {
				add("carries", "%s at priority %d, %s, %s", g.Slug, a.Priority, a.AdminState, a.Health)
			}
		}
	}
	return append(lines, identity(m)...)
}

func identity(m membership) []string {
	return []string{
		fmt.Sprintf("  %-10s  %s", "device id", m.DeviceID),
		fmt.Sprintf("  %-10s  %s", "membership", m.MembershipID),
	}
}

func truncatedNote(truncated bool) string {
	if truncated {
		return ", which lists only the first 5000 in a network"
	}
	return ""
}

func nonEmpty(values ...string) []string {
	var out []string
	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
