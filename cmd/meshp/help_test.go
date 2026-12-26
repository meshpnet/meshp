package main

import (
	"context"
	"errors"
	"flag"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// runnable is one thing somebody can run: a bare command, or a noun's verb.
type runnable struct {
	path []string
	c    command
}

func (r runnable) name() string { return "meshp " + strings.Join(r.path, " ") }

// runnables is every leaf of the table, so a test covers a command added later without being
// told about it.
func runnables() []runnable {
	var all []runnable
	for _, c := range commands {
		if len(c.verbs) == 0 {
			all = append(all, runnable{[]string{c.name}, c})
			continue
		}
		for _, v := range c.verbs {
			all = append(all, runnable{[]string{c.name, v.name}, v})
		}
	}
	return all
}

// flat is text with its line breaks and runs of spaces taken out, so prose can be found in
// help that has been wrapped.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// The shape every other test here relies on. A noun with a run of its own would never reach
// it, a verb with verbs would be a third level nothing dispatches, and an entry with neither
// is a command that does nothing.
func TestTheTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands {
		if seen[c.name] {
			t.Errorf("%q is in the table twice", c.name)
		}
		seen[c.name] = true
		if c.help == "" || c.about == "" {
			t.Errorf("%q needs both a one-line help and an about", c.name)
		}
		switch {
		case len(c.verbs) > 0 && c.run != nil:
			t.Errorf("%q has verbs and a run of its own, which nothing would reach", c.name)
		case len(c.verbs) > 0 && c.args != "":
			t.Errorf("%q is a noun with args written down; its verbs are its args", c.name)
		case len(c.verbs) == 0 && c.run == nil:
			t.Errorf("%q runs nothing", c.name)
		}

		verbs := map[string]bool{}
		for _, v := range c.verbs {
			if verbs[v.name] {
				t.Errorf("%s %s is in the table twice", c.name, v.name)
			}
			verbs[v.name] = true
			if v.run == nil || len(v.verbs) > 0 {
				t.Errorf("%s %s must run something and have no verbs of its own", c.name, v.name)
			}
			if v.help == "" || v.about == "" {
				t.Errorf("%s %s needs both a one-line help and an about", c.name, v.name)
			}
			// A verb spelled like a request for help would be shadowed by it.
			if isHelp(v.name) {
				t.Errorf("%s %s cannot be reached: it reads as a request for help", c.name, v.name)
			}
		}
	}
}

// #65. Every command answers --help with what it does and how it is typed, and only then its
// flags. `meshp status --help` used to print the flag package's bare list and then fail with
// "flag: help requested", which is the opposite of help for somebody whose network is broken.
//
// Run through the command itself, not by rendering the table, so a command whose flag set is
// named differently from its entry — or which parses its own flags — is caught.
func TestEveryCommandAnswersHelp(t *testing.T) {
	for _, r := range runnables() {
		for _, ask := range []string{"--help", "-h"} {
			var err error
			out := captureStdout(t, func() {
				err = dispatch(context.Background(), append(append([]string{}, r.path...), ask))
			})
			if !errors.Is(err, errHelpShown) {
				t.Errorf("%s %s: %v, want the help shown and nothing run", r.name(), ask, err)
				continue
			}

			usage := "Usage:\n  " + r.name()
			if r.c.args != "" {
				usage += " " + r.c.args
			}
			at := strings.Index(out, usage)
			if at < 0 {
				t.Errorf("%s %s does not give its usage line %q:\n%s", r.name(), ask, usage, out)
				continue
			}
			// What it does comes first. Flags with no description are what this replaced.
			about := strings.Index(flat(out), flat(wrap(r.c.about)))
			if about < 0 || about > strings.Index(flat(out), "Usage:") {
				t.Errorf("%s %s does not say what it does before its usage:\n%s", r.name(), ask, out)
			}
			if flags := strings.Index(out, "\nFlags:\n"); flags >= 0 && flags < at {
				t.Errorf("%s %s lists flags before saying how it is typed:\n%s", r.name(), ask, out)
			}
		}
	}
}

// `meshp device --help` used to answer `unknown verb "--help"`. A noun's help lists every verb
// it has, so somebody can get from the top-level help to any command without guessing.
func TestEveryNounAnswersHelp(t *testing.T) {
	for _, c := range commands {
		if len(c.verbs) == 0 {
			continue
		}
		for _, ask := range []string{"--help", "-h", "help"} {
			var err error
			out := captureStdout(t, func() {
				err = dispatch(context.Background(), []string{c.name, ask})
			})
			if !errors.Is(err, errHelpShown) {
				t.Errorf("meshp %s %s: %v, want the help shown", c.name, ask, err)
				continue
			}
			if !strings.Contains(flat(out), flat(wrap(c.about))) {
				t.Errorf("meshp %s %s does not say what the noun is for:\n%s", c.name, ask, out)
			}
			for _, v := range c.verbs {
				if !strings.Contains(out, v.invocation()) || !strings.Contains(out, v.help) {
					t.Errorf("meshp %s %s does not offer %q with its description:\n%s",
						c.name, ask, v.invocation(), out)
				}
			}
		}
	}
}

// The top-level help promises that per-command help exists. This is the test that the promise
// is kept, for every command it lists — which is the half of #65 that was broken.
func TestTheTopLevelHelpPromisesOnlyWhatExists(t *testing.T) {
	text := usageText()
	if !strings.Contains(text, "'meshp <command> --help'") {
		t.Fatalf("the help no longer points at per-command help:\n%s", text)
	}
	for _, c := range commands {
		var err error
		captureStdout(t, func() { err = dispatch(context.Background(), []string{c.name, "--help"}) })
		if !errors.Is(err, errHelpShown) {
			t.Errorf("the help offers 'meshp %s --help' and it answers %v", c.name, err)
		}
	}
}

// What a script and a person at a shell see: help that was asked for goes to stdout and exits
// zero; a mistake goes to stderr and does not.
func TestHelpExitsZeroAndAMistakeDoesNot(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		code       int
		stdoutHas  string
		stderrHas  string
		stderrNone bool
	}{
		{[]string{"status", "--help"}, 0, "Usage:\n  meshp status", "", true},
		{[]string{"doctor", "--help"}, 0, "Usage:\n  meshp doctor", "", true},
		{[]string{"join", "--help"}, 0, "Usage:\n  meshp join <token>", "", true},
		{[]string{"device", "--help"}, 0, "Verbs:", "", true},
		{[]string{"device", "revoke", "--help"}, 0, "Usage:\n  meshp device revoke <name|id>", "", true},
		{[]string{"device"}, 1, "", "takes a verb: list, show, revoke or forget", false},
		{[]string{"device", "frob"}, 1, "", `unknown verb "frob"`, false},
		{[]string{"status", "--bogus"}, 1, "", "'meshp status --help'", false},
		{[]string{"wibble"}, 1, "", `unknown command "wibble"`, false},
	} {
		stdout, stderr, code := runMeshp(t, tc.args...)
		if code != tc.code {
			t.Errorf("meshp %v exited %d, want %d\nstdout:\n%s\nstderr:\n%s",
				tc.args, code, tc.code, stdout, stderr)
		}
		if !strings.Contains(stdout, tc.stdoutHas) {
			t.Errorf("meshp %v: stdout lacks %q:\n%s", tc.args, tc.stdoutHas, stdout)
		}
		if !strings.Contains(stderr, tc.stderrHas) {
			t.Errorf("meshp %v: stderr lacks %q:\n%s", tc.args, tc.stderrHas, stderr)
		}
		if tc.stderrNone && stderr != "" {
			t.Errorf("meshp %v printed to stderr when asked for help:\n%s", tc.args, stderr)
		}
	}
}

// A missing or unknown verb is answered from the table, for every noun, so the list in the
// message is the list that dispatches.
func TestAMissingOrUnknownVerbIsAnsweredFromTheTable(t *testing.T) {
	for _, c := range commands {
		if len(c.verbs) == 0 {
			continue
		}
		missing := dispatch(context.Background(), []string{c.name})
		unknown := dispatch(context.Background(), []string{c.name, "wibble"})
		for _, err := range []error{missing, unknown} {
			if err == nil {
				t.Errorf("meshp %s accepted a missing or unknown verb", c.name)
				continue
			}
			if !strings.Contains(err.Error(), orList(c.verbNames())) {
				t.Errorf("meshp %s: %q does not list the verbs %s", c.name, err, orList(c.verbNames()))
			}
		}
		if unknown != nil && !strings.Contains(unknown.Error(), `"wibble"`) {
			t.Errorf("meshp %s: %q does not name what was typed", c.name, unknown)
		}
	}
}

// A command whose required arguments are missing says how it is typed in the table's words,
// rather than in a string written beside it that can drift from the help.
//
// Every command with a required argument checks it before signing in or asking meshpd, which
// is also what lets this run without either.
func TestAWrongShapeIsAnsweredWithTheUsageLine(t *testing.T) {
	for _, r := range runnables() {
		if !strings.HasPrefix(r.c.args, "<") {
			continue // nothing positional is required
		}
		err := r.c.run(context.Background(), nil)
		if err == nil {
			t.Errorf("%s ran with its required arguments missing", r.name())
			continue
		}
		want := "usage: " + r.name() + " " + r.c.args
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s with nothing after it says %q, want it to contain %q", r.name(), err, want)
		}
	}
}

// Help is read in a terminal. Prose wraps; a laid-out block is left alone.
func TestHelpWrapsProseAndLeavesLayoutAlone(t *testing.T) {
	for _, r := range runnables() {
		for _, line := range strings.Split(wrap(r.c.about), "\n") {
			if n := utf8.RuneCountInString(line); n > helpWidth && strings.Contains(line, " ") {
				t.Errorf("%s: a line of %d characters, past %d:\n%s", r.name(), n, helpWidth, line)
			}
		}
	}

	block := "  stranded   refusing traffic\n  idle       nothing"
	if got := wrap("Some prose.\n\n" + block); !strings.Contains(got, block) {
		t.Errorf("an indented block was reflowed:\n%s", got)
	}
	long := strings.Repeat("word ", 40)
	if lines := strings.Split(strings.TrimSpace(wrap(long)), "\n"); len(lines) < 2 {
		t.Errorf("200 characters of prose came back on one line")
	}
}

// Flags are written with two dashes, as every message here writes them, and a default is
// shown only when there is one worth saying.
func TestFlagsAreListedAsTheyAreTyped(t *testing.T) {
	fs := flag.NewFlagSet("meshp test", flag.ContinueOnError)
	fs.String("socket", "/run/meshpd.sock", "meshpd's local socket")
	fs.String("network", "", "Which network")
	fs.Bool("yes", false, "Do not ask")
	fs.Bool("wait", true, "Wait for it")

	got := flagList(fs)
	for _, want := range []string{
		`--socket string`, `(default "/run/meshpd.sock")`,
		`--network string`, `--yes `, `Wait for it (default true)`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	for _, wrong := range []string{`(default "")`, `(default false)`, "\n  -socket"} {
		if strings.Contains(got, wrong) {
			t.Errorf("has %q:\n%s", wrong, got)
		}
	}
}

// One noun with many verbs used to set the width of the whole help, pushing every other
// description past the edge of a terminal. It takes a second line instead.
func TestAWideRowDoesNotWidenTheColumn(t *testing.T) {
	wide := strings.Repeat("x", columnLimit+1)
	lines := strings.Split(strings.TrimRight(columns([][2]string{
		{"short", "first"}, {wide, "second"}, {"medium-ish", "third"},
	}), "\n"), "\n")
	want := []string{
		"  short       first",
		"  " + wide,
		"              second",
		"  medium-ish  third",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
