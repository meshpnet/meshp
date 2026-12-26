package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

const fixturePassword = "correct horse battery staple"

// signIn opens a session for somebody, with the password every fixture user has.
func (f *roleFixture) signIn(t *testing.T, email string) Session {
	t.Helper()
	session, err := f.store.SignIn(f.ctx, SignInRequest{Email: email, Password: fixturePassword})
	if err != nil {
		t.Fatalf("signing in as %s: %v", email, err)
	}
	return session
}

// signedIn is whose session a token is, or nil.
func (f *roleFixture) signedIn(t *testing.T, token string) *User {
	t.Helper()
	user, err := f.store.SessionUser(f.ctx, token)
	if err != nil {
		t.Fatalf("SessionUser: %v", err)
	}
	return user
}

// Everything that takes somebody's access away ends the sessions they already hold. A session
// that outlived the decision would be one the system agreed with and did not act on, and
// nothing on any page would show it.
func TestLosingAccessEndsEverySessionHeld(t *testing.T) {
	for _, tc := range []struct {
		name string
		take func(f *roleFixture, u User) error
	}{
		{"suspended", func(f *roleFixture, u User) error { return f.store.SetUserSuspended(f.ctx, f.org, u.ID, true) }},
		{"deleted", func(f *roleFixture, u User) error { return f.store.DeleteUser(f.ctx, f.org, u.ID) }},
		{"password changed", func(f *roleFixture, u User) error {
			return f.store.SetPassword(f.ctx, u.ID, "a different passphrase entirely")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoleFixture(t)
			sam := f.newUser(t, "sam@example.com")
			laptop, phone := f.signIn(t, sam.Email), f.signIn(t, sam.Email)
			bystander := f.signIn(t, f.user.Email)
			if got := f.signedIn(t, laptop.Token); got == nil || got.ID != sam.ID {
				t.Fatalf("a fresh session is for %+v, want Sam", got)
			}

			if err := tc.take(f, sam); err != nil {
				t.Fatal(err)
			}

			for where, session := range map[string]Session{"laptop": laptop, "phone": phone} {
				if got := f.signedIn(t, session.Token); got != nil {
					t.Errorf("the session on the %s still works", where)
				}
			}
			// Counted as well as tried. Reading a session refuses a suspended or deleted
			// person whether or not the row is there, so trying it alone would pass with the
			// rows left behind — and lifting the suspension would then sign them back in.
			var held int
			if err := f.store.pool.QueryRow(f.ctx,
				`SELECT count(*) FROM user_sessions WHERE user_id = $1`, sam.ID).Scan(&held); err != nil {
				t.Fatal(err)
			}
			if held != 0 {
				t.Errorf("%d sessions are still stored", held)
			}
			if f.signedIn(t, bystander.Token) == nil {
				t.Error("somebody else was signed out too")
			}
			if _, err := f.store.SignIn(f.ctx, SignInRequest{Email: sam.Email, Password: fixturePassword}); !errors.Is(err, ErrSignInRefused) {
				t.Errorf("signing in again with the old password: %v, want ErrSignInRefused", err)
			}
		})
	}
}

// Taking access from somebody in another organisation has to read as "no such user". The
// alternative tells one tenant's administrator which ids exist in another, and doing it would
// be worse.
func TestNobodyInAnotherOrganisationCanBeTouched(t *testing.T) {
	f := newRoleFixture(t)
	other, err := f.store.CreateOrganization(f.ctx, "globex", "Globex")
	if err != nil {
		t.Fatal(err)
	}
	session := f.signIn(t, f.user.Email)

	if err := f.store.DeleteUser(f.ctx, other.ID, f.user.ID); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("deleting across organisations: %v, want ErrNoSuchUser", err)
	}
	if err := f.store.SetUserSuspended(f.ctx, other.ID, f.user.ID, true); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("suspending across organisations: %v, want ErrNoSuchUser", err)
	}
	if err := f.store.SetPassword(f.ctx, uuid.New(), "a perfectly good passphrase"); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("a password for nobody: %v, want ErrNoSuchUser", err)
	}
	if f.signedIn(t, session.Token) == nil {
		t.Error("a refused change ended the session anyway")
	}

	people, err := f.store.ListUsers(f.ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(people) != 0 {
		t.Errorf("one organisation's list holds another's people: %+v", people)
	}
}

// Signing out ends the one session, and a browser presenting something already forgotten has
// got what it asked for.
func TestSigningOutEndsOneSession(t *testing.T) {
	f := newRoleFixture(t)
	here, there := f.signIn(t, f.user.Email), f.signIn(t, f.user.Email)

	for range 2 {
		if err := f.store.SignOut(f.ctx, here.Token); err != nil {
			t.Fatalf("SignOut: %v", err)
		}
	}
	if f.signedIn(t, here.Token) != nil {
		t.Error("signed out, and still signed in")
	}
	if f.signedIn(t, there.Token) == nil {
		t.Error("signing out here signed them out everywhere")
	}
	for _, token := range []string{"", "never-issued"} {
		if err := f.store.SignOut(f.ctx, token); err != nil {
			t.Errorf("SignOut(%q): %v", token, err)
		}
		if f.signedIn(t, token) != nil {
			t.Errorf("%q is somebody's session", token)
		}
	}
}

// An expired session stops working before anything sweeps it, and the sweep takes only what
// has expired. A page being watched keeps its session alive; the window moves when somebody
// uses it.
func TestSessionsExpireAndTheSweepTakesOnlyThose(t *testing.T) {
	f := newRoleFixture(t)
	abandoned, watched := f.signIn(t, f.user.Email), f.signIn(t, f.user.Email)
	idle := func(token string, until time.Duration) {
		t.Helper()
		if _, err := f.store.pool.Exec(f.ctx,
			`UPDATE user_sessions SET idle_expires_at = now() + $2::interval WHERE token_hash = $1`,
			hashSessionToken(token), until.String()); err != nil {
			t.Fatal(err)
		}
	}
	idle(abandoned.Token, -time.Minute)
	idle(watched.Token, time.Minute) // nearly out, and then used

	if f.signedIn(t, abandoned.Token) != nil {
		t.Error("a session past its idle window still works")
	}
	if f.signedIn(t, watched.Token) == nil {
		t.Fatal("a session inside its idle window does not work")
	}
	var until time.Time
	if err := f.store.pool.QueryRow(f.ctx, `SELECT idle_expires_at FROM user_sessions WHERE token_hash = $1`,
		hashSessionToken(watched.Token)).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(until); left < SessionIdle/2 {
		t.Errorf("using a session left it %s to live, want the window moved on", left)
	}

	swept, err := f.store.SweepSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if swept != 1 {
		t.Errorf("swept %d sessions, want the one that expired", swept)
	}
	if f.signedIn(t, watched.Token) == nil {
		t.Error("the sweep took a live session")
	}
}

// Whether there is an account yet is what decides if the bootstrap secret should still be in
// use, so it has to change the moment there is one.
func TestWhetherAnybodyHasAnAccountYet(t *testing.T) {
	s := freshStore(t)
	ctx := testContext(t)
	if any, err := s.AnyUsers(ctx); err != nil || any {
		t.Errorf("a new deployment: any=%v err=%v, want none", any, err)
	}

	f := newRoleFixture(t)
	if any, err := f.store.AnyUsers(f.ctx); err != nil || !any {
		t.Errorf("after creating somebody: any=%v err=%v, want some", any, err)
	}
	people, err := f.store.ListUsers(f.ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if len(people) != 1 || people[0].Email != f.user.Email || people[0].Suspended {
		t.Errorf("the list is %+v, want the one person, not suspended", people)
	}
	orgs, err := f.store.ListOrganizations(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 1 || orgs[0].ID != f.org || orgs[0].Networks != 2 {
		t.Errorf("the organisations are %+v, want one holding both networks", orgs)
	}
}
