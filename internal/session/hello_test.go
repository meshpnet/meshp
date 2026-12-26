package session

import "testing"

// The hello comes before anything else, every time (#252).
//
// It used to be queued beside the nudge that sends the snapshot, and a select took whichever it
// liked, so any one session proved nothing: it was right about half the time. Twenty in a row
// would come out right by luck about once in a million runs. openRawSession is what checks.
func TestTheServersHelloIsTheFirstThingSent(t *testing.T) {
	f := newFixture(t)
	alice := f.enrolDevice("alice")
	for range 20 {
		conn := f.openRawSession(alice)
		_ = conn.CloseNow()
	}
}
