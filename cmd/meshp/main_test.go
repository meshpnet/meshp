package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test binary doubles as meshp. Exit codes and which stream something went to are what a
// script sees, and neither can be asserted from inside the process that would exit.
const (
	runMainEnv = "MESHP_TEST_RUN_MAIN"
	argsEnv    = "MESHP_TEST_ARGS"
)

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		os.Args = append([]string{"meshp"}, strings.Split(os.Getenv(argsEnv), "\x1f")...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runMeshp runs main with args in a child process, as somebody at a shell would.
func runMeshp(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runMainEnv+"=1", argsEnv+"="+strings.Join(args, "\x1f"))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		code = exit.ExitCode()
	case err != nil:
		t.Fatalf("running meshp %v: %v", args, err)
	}
	return out.String(), errOut.String(), code
}

// captureStdout returns what fn printed.
//
// Read while fn runs rather than after, so output larger than a pipe's buffer cannot block
// the writer forever.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	original := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	got := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		got <- buf.String()
	}()
	defer func() {
		_ = w.Close()
		os.Stdout = original
	}()
	fn()
	_ = w.Close()
	os.Stdout = original
	return <-got
}
