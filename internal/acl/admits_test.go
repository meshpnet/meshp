package acl

import "testing"

// The question a device with no packet filter turns on (ADR-0033): does this policy ask it
// to refuse anything a peer could send? Only a rule from "*" on every protocol and port
// says it does not, and every way of nearly writing one has to be read as a restriction —
// a mistake in the generous direction places a device that enforces nothing under a policy
// that says it does.
func TestOnlyARuleFromEveryDeviceOnEverythingAdmitsEveryDevice(t *testing.T) {
	mac := device("mac", "100.90.0.5/32", "workstation")
	server := device("server", "100.90.0.2/32", "server")

	for _, tc := range []struct {
		name  string
		rules []Rule
		subj  Device
		want  bool
	}{
		{"everything to everything", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"*"}}}, mac, true},
		{"everything to its tag", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}}}, mac, true},
		{"spelled any", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "any"}}, mac, true},
		{"everything to a prefix it is in", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"100.90.0.0/24"}}}, mac, true},
		{"one source among several is everything", []Rule{{Src: []Selector{"tag:admin", "*"}, Dst: []Selector{"tag:workstation"}}}, mac, true},

		// A rule about somewhere else says nothing about this device.
		{"everything to another device", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:server"}}}, mac, false},
		{"no rules at all", nil, mac, false},
		// The cases a device with no filter must not be placed under.
		{"one protocol", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "tcp"}}, mac, false},
		{"some ports", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "tcp", Ports: []string{"22"}}}, mac, false},
		{"some sources", []Rule{{Src: []Selector{"tag:admin"}, Dst: []Selector{"tag:workstation"}}}, mac, false},
		{
			// Every protocol meshp names, and still not every protocol: GRE, SCTP and the
			// rest would be refused by a filter and admitted without one.
			"three protocols in three rules",
			[]Rule{
				{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "tcp"},
				{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "udp"},
				{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}, Protocol: "icmp"},
			},
			mac, false,
		},
		{
			// Admits every device there is today, and not the first one enrolled without the
			// tag. The document has to say "*" for the answer to survive the next join.
			"a tag every device happens to carry",
			[]Rule{{Src: []Selector{"tag:workstation"}, Dst: []Selector{"tag:workstation"}}},
			mac, false,
		},
		{
			// Admits every device, and is refused anyway so the refusal can say exactly what
			// to write. The one spelling is documented rather than reasoned about.
			"a literal everything",
			[]Rule{{Src: []Selector{"0.0.0.0/0", "::/0"}, Dst: []Selector{"tag:workstation"}}},
			mac, false,
		},
		{"a server, under a rule about the workstation", []Rule{{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}}}, server, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := doc(tc.rules...).AdmitsEveryDeviceTo(tc.subj); got != tc.want {
				t.Errorf("AdmitsEveryDeviceTo = %v, want %v", got, tc.want)
			}
		})
	}
}

// The compiled filter carries the answer, because the agent has to act on it and cannot
// work it out: its prefixes name the devices that existed when it was compiled.
func TestTheFilterSaysWhetherItAdmitsEveryDevice(t *testing.T) {
	mac := device("mac", "100.90.0.5/32", "workstation")
	server := device("server", "100.90.0.2/32", "server")
	devices := []Device{mac, server}
	policy := doc(
		Rule{Src: []Selector{"*"}, Dst: []Selector{"tag:workstation"}},
		Rule{Src: []Selector{"tag:workstation"}, Dst: []Selector{"tag:server"}, Protocol: "tcp", Ports: []string{"22"}},
	)

	forMac, err := Compile(policy, mac, devices)
	if err != nil {
		t.Fatal(err)
	}
	if !forMac.GetAdmitsEveryDevice() {
		t.Error("the workstation's filter does not say every device may reach it")
	}

	forServer, err := Compile(policy, server, devices)
	if err != nil {
		t.Fatal(err)
	}
	if forServer.GetAdmitsEveryDevice() {
		t.Error("the server's filter says every device may reach it; only workstations may, on 22")
	}
}
