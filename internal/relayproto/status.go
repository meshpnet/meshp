package relayproto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The status exchange: the control plane asking a relay how it is (ADR-0036).
//
// Two layouts, both fixed-width at the front so parsing cannot disagree with writing:
//
//	request  16  nonce
//	          n  the token the relay verifies, as it would a hello's
//
//	reply    16  the request's nonce, echoed
//	          4  sessions the relay holds and would still forward for, big endian
//	          …  nothing yet; a reader ignores what follows, so a field can be added
//	             without a relay and a control plane having to be upgraded together
//
// The nonce leads the request rather than following the token so that this package needs
// no knowledge of how long a token is — relaytoken depends on this package, not the other
// way round.

// DeploymentNetwork is the network a token names when it speaks for the deployment itself
// rather than for a device in one of its networks: the nil UUID, which no network has,
// because every network id is a random one.
//
// A relay answers a status request only for a token naming this, and refuses a hello that
// names it. The two credentials are therefore not interchangeable in either direction: the
// control plane's question cannot be replayed to join a session, and an agent's token —
// which every enrolled device holds — cannot be used to ask a relay how many sessions it is
// carrying for everybody else's networks.
const DeploymentNetwork = "00000000-0000-0000-0000-000000000000"

// NonceLen is the size of the nonce a status request carries and its reply echoes.
//
// It is what makes a reply belong to a request. The reply is not signed — a relay has no
// identity a deployment trusts (ADR-0017 anticipates one and nothing issues it) — so the
// nonce is the whole of what stops a sender who is not on the path from answering on a
// relay's behalf. Sixteen random bytes is far more than anybody can guess within the
// seconds a request is outstanding.
const NonceLen = 16

// statusReplyLen is the shortest reply this version can read.
const statusReplyLen = NonceLen + 4

// ErrMalformedStatus means a status payload is not the shape either layout requires.
var ErrMalformedStatus = errors.New("relayproto: malformed status payload")

// StatusRequest is the payload of a TypeStatus frame.
type StatusRequest struct {
	Nonce [NonceLen]byte

	// Token is the capability the relay checks before answering. Opaque here; the relay
	// verifies it exactly as it verifies a hello's.
	Token []byte
}

// Encode renders the payload.
func (r StatusRequest) Encode() []byte {
	out := make([]byte, NonceLen+len(r.Token))
	copy(out, r.Nonce[:])
	copy(out[NonceLen:], r.Token)
	return out
}

// ParseStatusRequest reads a TypeStatus payload. The token aliases payload.
func ParseStatusRequest(payload []byte) (StatusRequest, error) {
	if len(payload) <= NonceLen {
		return StatusRequest{}, fmt.Errorf("%w: a request of %d bytes has no token after its nonce",
			ErrMalformedStatus, len(payload))
	}
	var r StatusRequest
	copy(r.Nonce[:], payload[:NonceLen])
	r.Token = payload[NonceLen:]
	return r, nil
}

// Status is what a relay says about itself: the payload of a TypeStatusReply.
type Status struct {
	Nonce [NonceLen]byte

	// Sessions is how many agents the relay would still forward for — every session heard
	// from within its idle window, which is the relay's own definition of a session that
	// exists. Deliberately not the number currently passing traffic: a relay that answered
	// "nobody is sending" while it still held sessions it would forward for would be
	// reporting itself empty while it is not.
	Sessions uint32
}

// Encode renders the payload.
func (s Status) Encode() []byte {
	out := make([]byte, statusReplyLen)
	copy(out, s.Nonce[:])
	binary.BigEndian.PutUint32(out[NonceLen:], s.Sessions)
	return out
}

// ParseStatus reads a TypeStatusReply payload. Bytes after the fields this version knows are
// ignored, so a newer relay can say more without an older control plane refusing the answer.
func ParseStatus(payload []byte) (Status, error) {
	if len(payload) < statusReplyLen {
		return Status{}, fmt.Errorf("%w: a reply of %d bytes, need at least %d",
			ErrMalformedStatus, len(payload), statusReplyLen)
	}
	var s Status
	copy(s.Nonce[:], payload[:NonceLen])
	s.Sessions = binary.BigEndian.Uint32(payload[NonceLen:])
	return s, nil
}
