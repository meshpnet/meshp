package relayproto

import (
	"bytes"
	"errors"
	"testing"
)

func TestAStatusRequestSurvivesARoundTrip(t *testing.T) {
	want := StatusRequest{Token: []byte("a signed token, notionally")}
	for i := range want.Nonce {
		want.Nonce[i] = byte(i + 1)
	}

	got, err := ParseStatusRequest(want.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Nonce != want.Nonce {
		t.Error("the nonce did not survive")
	}
	if !bytes.Equal(got.Token, want.Token) {
		t.Errorf("the token is %q, want %q", got.Token, want.Token)
	}
}

// A request is a nonce and a token, and one without a token authenticates nobody.
func TestAStatusRequestWithoutATokenIsMalformed(t *testing.T) {
	for _, n := range []int{0, 1, NonceLen} {
		if _, err := ParseStatusRequest(make([]byte, n)); !errors.Is(err, ErrMalformedStatus) {
			t.Errorf("a %d-byte request parsed with %v, want ErrMalformedStatus", n, err)
		}
	}
}

func TestAStatusSurvivesARoundTrip(t *testing.T) {
	want := Status{Sessions: 70000}
	for i := range want.Nonce {
		want.Nonce[i] = byte(0xF0 + i)
	}
	got, err := ParseStatus(want.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// A newer relay may say more than this version knows how to read, and an older control plane
// must still take the part it understands — otherwise adding a field would need every relay
// and every control plane upgraded at once, which is the coupling the layout exists to avoid.
func TestAStatusWithFieldsThisVersionDoesNotKnowStillParses(t *testing.T) {
	want := Status{Sessions: 3}
	longer := append(want.Encode(), 0xDE, 0xAD, 0xBE, 0xEF)
	got, err := ParseStatus(longer)
	if err != nil {
		t.Fatalf("a longer reply was refused: %v", err)
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// A reply too short to hold a count is not a reply that says zero. Reading it as one would
// report a relay empty on the strength of nothing.
func TestATruncatedStatusIsMalformedRatherThanZero(t *testing.T) {
	full := Status{Sessions: 5}.Encode()
	for n := 0; n < len(full); n++ {
		if _, err := ParseStatus(full[:n]); !errors.Is(err, ErrMalformedStatus) {
			t.Errorf("a %d-byte reply parsed with %v, want ErrMalformedStatus", n, err)
		}
	}
}
