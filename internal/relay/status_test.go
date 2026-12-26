package relay

import (
	"testing"
	"time"

	"github.com/meshpnet/meshp/internal/relayproto"
)

// The control plane's key in these tests. Any key will do: the relay checks only that the
// frame and its token name the same one.
const prober = 0xC0

func statusFrame(network string, k byte, nonce byte) relayproto.Frame {
	var n [relayproto.NonceLen]byte
	for i := range n {
		n[i] = nonce
	}
	return relayproto.Frame{
		Type:    relayproto.TypeStatus,
		Key:     key(k),
		Payload: relayproto.StatusRequest{Nonce: n, Token: token(network, k)}.Encode(),
	}
}

// ask puts the control plane's question and returns the answer, failing if there is none.
func (f *fixture) ask(nonce byte) relayproto.Status {
	f.t.Helper()
	out := f.send(addr("198.51.100.1:40000"), statusFrame(relayproto.DeploymentNetwork, prober, nonce))
	if len(out) != 1 || out[0].Frame.Type != relayproto.TypeStatusReply {
		f.t.Fatalf("the control plane's status request was not answered: %+v", out)
	}
	if out[0].To != addr("198.51.100.1:40000") {
		f.t.Errorf("the answer went to %s, not to who asked", out[0].To)
	}
	status, err := relayproto.ParseStatus(out[0].Frame.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	return status
}

// The count the control plane reads a drain's progress from is what this relay would still
// forward for. Every live session counts, and one past the idle window does not — the same
// line forwarding draws, so the two cannot disagree about whether somebody is still here.
func TestAStatusAnswerCountsTheSessionsTheRelayWouldStillForwardFor(t *testing.T) {
	f := newFixture(t)

	if got := f.ask(1).Sessions; got != 0 {
		t.Fatalf("a relay nobody has joined reports %d sessions", got)
	}

	f.join("acme", 1, "203.0.113.1:1000")
	f.join("acme", 2, "203.0.113.2:1000")
	f.join("globex", 3, "203.0.113.3:1000")

	status := f.ask(7)
	if status.Sessions != 3 {
		t.Errorf("three agents joined and the relay reports %d sessions", status.Sessions)
	}
	var want [relayproto.NonceLen]byte
	for i := range want {
		want[i] = 7
	}
	if status.Nonce != want {
		t.Error("the answer does not echo the question's nonce, so nothing can tell it belongs to it")
	}

	// One agent keeps talking and the others go quiet. A session still inside the idle
	// window is one the relay would forward for, so it counts, however quiet it has been.
	f.clk.Advance(DefaultIdle - time.Second)
	f.send(addr("203.0.113.1:1000"), relayproto.Frame{Type: relayproto.TypePing, Key: key(1), Payload: []byte("k")})
	if got := f.ask(2).Sessions; got != 3 {
		t.Errorf("inside the idle window the relay reports %d sessions, want all 3", got)
	}

	// Past it, without a sweep having run. The count must follow the rule rather than the
	// sweeper's timetable, or a relay would report sessions it would refuse to forward for
	// — harmless — or, if the rule moved and this did not, the reverse.
	f.clk.Advance(2 * time.Second)
	if got := f.ask(3).Sessions; got != 1 {
		t.Errorf("after two sessions went idle the relay reports %d, want the 1 still talking", got)
	}
}

// Asking how many sessions a relay holds must not add one. A question that counted itself
// could never be answered with zero, and zero is the answer a drain is waiting for.
func TestAskingDoesNotCreateASession(t *testing.T) {
	f := newFixture(t)
	for i := byte(0); i < 5; i++ {
		if got := f.ask(i).Sessions; got != 0 {
			t.Fatalf("question %d: a relay nobody has joined reports %d sessions", i, got)
		}
	}
	if _, ok := f.srv.Session(key(prober)); ok {
		t.Error("the control plane's question left a session behind")
	}
	if st := f.srv.Stats(); st.Sessions != 0 || st.StatusAnswered != 5 {
		t.Errorf("stats after five questions: %d sessions, %d answered", st.Sessions, st.StatusAnswered)
	}
}

// Every agent holds a valid token for its own network, and a relay serves many customers. How
// many sessions it is carrying for all of them is not something one device may ask.
func TestADevicesTokenCannotAskForStatus(t *testing.T) {
	f := newFixture(t)
	f.join("acme", 1, "203.0.113.1:1000")

	out := f.send(addr("203.0.113.1:1000"), statusFrame("acme", 1, 9))
	for _, o := range out {
		if o.Frame.Type == relayproto.TypeStatusReply {
			t.Fatal("a device's credential was answered with the relay's session count")
		}
	}
	if len(out) != 1 || out[0].Frame.Type != relayproto.TypeRefused {
		t.Errorf("a device asking for status got %+v, want a refusal", out)
	}
	if st := f.srv.Stats(); st.StatusRefused != 1 || st.StatusAnswered != 0 {
		t.Errorf("stats: %d refused, %d answered", st.StatusRefused, st.StatusAnswered)
	}
}

// And the reverse: the control plane's question grants nothing else. Somebody who copied one
// off the wire must not be able to use it to register a session.
func TestTheDeploymentsStatusCredentialCannotJoin(t *testing.T) {
	f := newFixture(t)
	out := f.send(addr("203.0.113.9:1000"), relayproto.Frame{
		Type: relayproto.TypeHello, Key: key(prober), Payload: token(relayproto.DeploymentNetwork, prober),
	})
	if len(out) != 1 || out[0].Frame.Type != relayproto.TypeRefused {
		t.Errorf("a hello carrying the status credential got %+v, want a refusal", out)
	}
	if _, ok := f.srv.Session(key(prober)); ok {
		t.Error("the status credential registered a session")
	}
}

// A relay that cannot verify the question refuses it out loud, because from the control
// plane's side a refusal and silence mean different things: silence could be the network,
// a refusal is this relay holding the wrong public key — which refuses every agent too.
func TestAStatusRequestThatDoesNotVerifyIsRefused(t *testing.T) {
	f := newFixture(t)
	f.srv.auth = fakeAuth{refuse: true}

	out := f.send(addr("198.51.100.1:40000"), statusFrame(relayproto.DeploymentNetwork, prober, 1))
	if len(out) != 1 || out[0].Frame.Type != relayproto.TypeRefused {
		t.Errorf("an unverifiable status request got %+v, want a refusal", out)
	}

	// The frame's key must be the one its token names, as for a hello.
	f.srv.auth = fakeAuth{}
	mismatched := statusFrame(relayproto.DeploymentNetwork, prober, 1)
	mismatched.Key = key(prober + 1)
	out = f.send(addr("198.51.100.1:40000"), mismatched)
	if len(out) != 1 || out[0].Frame.Type != relayproto.TypeRefused {
		t.Errorf("a status request whose key is not its token's got %+v, want a refusal", out)
	}
}

// A request too short to carry a token is noise, and noise on a public port gets nothing.
func TestAMalformedStatusRequestIsIgnored(t *testing.T) {
	f := newFixture(t)
	out := f.send(addr("198.51.100.1:40000"), relayproto.Frame{
		Type: relayproto.TypeStatus, Key: key(prober), Payload: make([]byte, relayproto.NonceLen),
	})
	if len(out) != 0 {
		t.Errorf("a status request with no token got %+v, want nothing", out)
	}
}
