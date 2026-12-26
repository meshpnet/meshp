package main

import (
	"strings"
	"testing"
	"time"
)

func showing(m membership, devices []overviewDevice, version int64) string {
	o := networkOverview{Devices: devices}
	o.Network.StateVersion = version
	return strings.Join(describeDevice(m, network{Slug: "hq", OrganizationSlug: "acme"}, o), "\n")
}

// Enrolled and never heard from is usually an installation that did not finish, and gone
// quiet is a device that went away. They are fixed in different places, so they are said
// differently.
func TestNeverConnectedIsToldFromGoneQuiet(t *testing.T) {
	m := membership{MembershipID: "m-1", DeviceName: "laptop", State: "active"}

	text := showing(m, []overviewDevice{{MembershipID: "m-1"}}, 1)
	if !strings.Contains(text, "never connected") {
		t.Errorf("a device never heard from:\n%s", text)
	}

	heard := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	text = showing(m, []overviewDevice{{MembershipID: "m-1", LastAckAt: &heard}}, 1)
	if !strings.Contains(text, "last heard from 2026-11-01T09:00:00Z") {
		t.Errorf("a device that went quiet:\n%s", text)
	}
}

// A number beside another number is a subtraction somebody has to do while something is
// broken.
func TestADeviceBehindSaysByHowMuch(t *testing.T) {
	m := membership{MembershipID: "m-1", State: "active"}
	text := showing(m, []overviewDevice{{MembershipID: "m-1", Connected: true, AppliedVersion: 7}}, 10)
	if !strings.Contains(text, "version 7 of 10, 3 behind") {
		t.Errorf("behind:\n%s", text)
	}
	text = showing(m, []overviewDevice{{MembershipID: "m-1", Connected: true, AppliedVersion: 10}}, 10)
	if strings.Contains(text, "behind") {
		t.Errorf("a current device is said to be behind:\n%s", text)
	}
}

func TestFaultsAreListedAndNoneIsSaid(t *testing.T) {
	m := membership{MembershipID: "m-1", State: "active"}
	text := showing(m, []overviewDevice{{MembershipID: "m-1"}}, 1)
	if !strings.Contains(text, "faults      none") {
		t.Errorf("no faults is not said:\n%s", text)
	}

	d := overviewDevice{MembershipID: "m-1"}
	d.Faults = append(d.Faults, struct {
		Message string `json:"message"`
	}{Message: "could not apply: routes"})
	text = showing(m, []overviewDevice{d}, 1)
	if !strings.Contains(text, "could not apply: routes") {
		t.Errorf("a fault is not shown:\n%s", text)
	}
}

func TestWhatADeviceCarriesIsShown(t *testing.T) {
	m := membership{MembershipID: "m-1", State: "active"}
	o := networkOverview{Devices: []overviewDevice{{MembershipID: "m-1"}}}
	o.RouteGroups = append(o.RouteGroups, struct {
		Slug        string       `json:"slug"`
		Advertisers []advertiser `json:"advertisers"`
	}{Slug: "branch-lan", Advertisers: []advertiser{
		{MembershipID: "m-2", Priority: 1},
		{MembershipID: "m-1", Priority: 2, AdminState: "draining", Health: "healthy"},
	}})
	text := strings.Join(describeDevice(m, network{}, o), "\n")
	if !strings.Contains(text, "branch-lan at priority 2, draining, healthy") {
		t.Errorf("what it carries:\n%s", text)
	}
	if strings.Count(text, "carries") != 1 {
		t.Errorf("another device's offer was attributed to this one:\n%s", text)
	}
}

// The overview carries a bounded number of devices. One past the limit is said to be missing
// from it, rather than shown as a device with nothing to report.
func TestADeviceTheOverviewLeftOutIsSaidToBe(t *testing.T) {
	m := membership{MembershipID: "m-9", DeviceName: "far-away", State: "active"}
	o := networkOverview{Devices: []overviewDevice{{MembershipID: "m-1"}}, DevicesTruncated: true}
	text := strings.Join(describeDevice(m, network{}, o), "\n")
	if !strings.Contains(text, "does not include this device") || !strings.Contains(text, "5000") {
		t.Errorf("a device missing from the overview:\n%s", text)
	}
	if strings.Contains(text, "faults") {
		t.Errorf("a device the overview left out was described as having no faults:\n%s", text)
	}
}
