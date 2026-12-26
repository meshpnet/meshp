package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The scripts are run, not read. A completion script that contains the right words and does
// not offer them is the failure worth catching, and only a shell can show it.

func shellOrSkip(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed here; the macOS job has it", name)
	}
	return path
}

// run runs a shell and returns its stdout split into lines, failing on anything it says on
// stderr — a script with a syntax error still defines half a function.
func run(t *testing.T, shell string, args ...string) []string {
	t.Helper()
	cmd := exec.Command(shell, args...)
	// No startup files: a user's rc must not decide whether this passes.
	cmd.Env = append(os.Environ(), "BASH_ENV=", "ENV=")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || stderr.Len() > 0 {
		t.Fatalf("%s %v: %v\n%s", filepath.Base(shell), args, err, stderr.String())
	}
	var lines []string
	for _, l := range strings.Split(stdout.String(), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

func writeScript(t *testing.T, name, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// bashOffers is what pressing tab after words offers, with the last word the one being typed.
func bashOffers(t *testing.T, script string, words ...string) []string {
	t.Helper()
	bash := shellOrSkip(t, "bash")
	path := writeScript(t, "meshp.bash", script)
	// Sourced from a file rather than from <(...), which bash 3.2 cannot do.
	body := `source "$1"; shift; COMP_WORDS=("$@"); COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 )); ` +
		`_meshp; printf '%s\n' "${COMPREPLY[@]}"`
	got := run(t, bash, append([]string{"--norc", "--noprofile", "-c", body, "_", path}, words...)...)
	sort.Strings(got)
	return got
}

// zshStubs stand in for the completion system, which only an interactive shell has: what
// _describe is handed is what zsh would offer, and _files and compdef say they were reached.
const zshStubs = `compdef() { print -r -- "compdef: $*" }; ` +
	`_describe() { print -rl -- "${(@P)2}" }; ` +
	`_files() { print -r -- "<files>" }; `

// zshOffers is what zsh offers after words, as name:description pairs, with the script loaded
// the way `source <(meshp completion zsh)` loads it.
func zshOffers(t *testing.T, script string, words ...string) []string {
	t.Helper()
	zsh := shellOrSkip(t, "zsh")
	path := writeScript(t, "meshp.zsh", script)
	body := zshStubs + `source "$1"; shift; words=("$@"); CURRENT=$#words; _meshp`
	return run(t, zsh, append([]string{"-f", "-c", body, "_", path}, words...)...)
}

// names takes the descriptions off zsh's candidates.
func names(candidates []string) []string {
	var out []string
	for _, c := range candidates {
		name, _, _ := strings.Cut(c, ":")
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func topLevel(cmds []command) []string {
	var out []string
	for _, c := range cmds {
		out = append(out, c.name)
	}
	sort.Strings(out)
	return out
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// #63: `meshp <tab>` offers the commands and nouns, and `meshp <noun> <tab>` its verbs —
// every one the table has, and nothing else.
func TestBashCompletesWhatTheTableHas(t *testing.T) {
	script := bashCompletion(commands)

	if got, want := bashOffers(t, script, "meshp", ""), topLevel(commands); !reflect.DeepEqual(got, want) {
		t.Errorf("meshp <tab> offers %v, want %v", got, want)
	}
	if got, want := bashOffers(t, script, "meshp", "d"), []string{"device", "dns", "doctor", "down"}; !reflect.DeepEqual(got, want) {
		t.Errorf("meshp d<tab> offers %v, want %v", got, want)
	}
	for _, c := range commands {
		got := bashOffers(t, script, "meshp", c.name, "")
		if want := sorted(c.verbNames()); !reflect.DeepEqual(got, want) {
			// A command with no verbs offers nothing here, and bash falls back to file names.
			t.Errorf("meshp %s <tab> offers %v, want %v", c.name, got, want)
		}
	}
	if got := bashOffers(t, script, "meshp", "device", "r"); !reflect.DeepEqual(got, []string{"revoke"}) {
		t.Errorf("meshp device r<tab> offers %v", got)
	}
}

// Registered for meshp, with file names to fall back on past the verb — `acl apply <file>`.
func TestBashRegistersForMeshpWithFilesToFallBackOn(t *testing.T) {
	bash := shellOrSkip(t, "bash")
	path := writeScript(t, "meshp.bash", bashCompletion(commands))
	got := strings.Join(run(t, bash, "--norc", "--noprofile", "-c", `source "$1"; complete -p meshp`, "_", path), "\n")
	if !strings.Contains(got, "-F _meshp") || !strings.Contains(got, "-o default") {
		t.Errorf("registered as %q", got)
	}
}

// zsh shows what each one does beside it, from the same one-line help the top-level help
// prints — including the ones with an apostrophe in, which is where quoting goes wrong.
func TestZshCompletesWhatTheTableHasWithDescriptions(t *testing.T) {
	script := zshCompletion(commands)

	got := zshOffers(t, script, "meshp", "")
	if len(got) == 0 || got[0] != "compdef: _meshp meshp" {
		t.Fatalf("sourcing it did not register it with compdef: %v", got)
	}
	got = got[1:]
	if want := topLevel(commands); !reflect.DeepEqual(names(got), want) {
		t.Errorf("meshp <tab> offers %v, want %v", names(got), want)
	}
	for _, c := range commands {
		if !contains(got, c.name+":"+c.help) {
			t.Errorf("%s is not offered with its description %q: %v", c.name, c.help, got)
		}
	}

	for _, c := range commands {
		offered := zshOffers(t, script, "meshp", c.name, "")[1:]
		if len(c.verbs) == 0 {
			if !reflect.DeepEqual(offered, []string{"<files>"}) {
				t.Errorf("meshp %s <tab> offers %v, want file names", c.name, offered)
			}
			continue
		}
		if want := sorted(c.verbNames()); !reflect.DeepEqual(names(offered), want) {
			t.Errorf("meshp %s <tab> offers %v, want %v", c.name, names(offered), want)
		}
		for _, v := range c.verbs {
			if !contains(offered, v.name+":"+v.help) {
				t.Errorf("%s %s is not offered with its description: %v", c.name, v.name, offered)
			}
		}
	}
}

// Saved as _meshp on $fpath, zsh autoloads it as the function itself. It must complete then
// too, and not call compdef, which the completion system has already done from #compdef.
func TestZshCompletesWhenAutoloadedFromFpath(t *testing.T) {
	zsh := shellOrSkip(t, "zsh")
	dir := filepath.Dir(writeScript(t, "_meshp", zshCompletion(commands)))
	body := zshStubs + `fpath=("$1" $fpath); autoload -Uz _meshp; shift; words=("$@"); CURRENT=$#words; _meshp`
	got := run(t, zsh, "-f", "-c", body, "_", dir, "meshp", "")
	if want := topLevel(commands); !reflect.DeepEqual(names(got), want) {
		t.Errorf("autoloaded, meshp <tab> offers %v, want %v", got, want)
	}
}

// The other half of #63's "done when": a noun added to the table completes without anybody
// touching the completion code. Nothing here is told about widget except the table.
func TestANewNounCompletesWithoutTouchingTheCompletionCode(t *testing.T) {
	extended := append(append([]command(nil), commands...), command{
		name: "widget", help: "Widgets, which somebody added later",
		verbs: []command{{name: "spin", help: "Spin a widget"}, {name: "stop", help: "Stop one"}},
	})

	if !contains(bashOffers(t, bashCompletion(extended), "meshp", "w"), "widget") {
		t.Error("bash does not offer a noun that was added to the table")
	}
	if got := bashOffers(t, bashCompletion(extended), "meshp", "widget", ""); !reflect.DeepEqual(got, []string{"spin", "stop"}) {
		t.Errorf("bash offers %v for the new noun's verbs", got)
	}
	if got := zshOffers(t, zshCompletion(extended), "meshp", "widget", ""); !contains(got, "spin:Spin a widget") {
		t.Errorf("zsh offers %v for the new noun's verbs", got)
	}
}

// `meshp completion bash` prints the script and nothing else, and exits zero, so that
// `source <(meshp completion bash)` loads exactly it.
func TestTheCompletionCommandPrintsTheScript(t *testing.T) {
	for shell, want := range map[string]string{
		"bash": bashCompletion(commands),
		"zsh":  zshCompletion(commands),
	} {
		stdout, stderr, code := runMeshp(t, "completion", shell)
		if code != 0 || stderr != "" {
			t.Errorf("meshp completion %s exited %d: %s", shell, code, stderr)
		}
		if stdout != want {
			t.Errorf("meshp completion %s printed something other than the script:\n%s", shell, stdout)
		}
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
