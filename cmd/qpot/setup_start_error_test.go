package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/qpot/qpot/internal/config"
	"github.com/qpot/qpot/internal/hostsetup"
	"github.com/qpot/qpot/internal/instance"
)

// Setup wrapped every start failure in "Docker Compose stopped with an error
// (shown above)". A refusal that has its own code now keeps it, and only a
// Compose that ran is blamed.
func TestStartErrorBlamesComposeOnlyWhenItRan(t *testing.T) {
	refusal := hostsetup.E("QP-DOCKER-011").WithWhy("no runsc").WithFix("install it")
	if e := startError(fmt.Errorf("failed to prepare instance for start: %w", refusal)); e.Code != "QP-DOCKER-011" || e.Cause() != "no runsc" || e.Remedy() != "install it" {
		t.Errorf("a coded refusal became %s: %s", e.Code, e.Cause())
	}
	compose := startError(fmt.Errorf("%w (see the output above): %w", instance.ErrComposeUp, errors.New("exit status 1")))
	if compose.Code != "QP-INST-003" || !strings.Contains(compose.Cause(), "Docker Compose ran") {
		t.Errorf("a failed Compose: %s: %s", compose.Code, compose.Cause())
	}
	before := startError(errors.New("lock instance deployment: disk full"))
	if before.Code != "QP-INST-003" || !strings.Contains(before.Cause(), "before Docker Compose ran") || !strings.Contains(before.Details, "disk full") {
		t.Errorf("a failure before Compose: %s: %s (%s)", before.Code, before.Cause(), before.Details)
	}
}

// The same through the real start: without gVisor it is refused with the
// isolation's own code and Compose is never called.
func TestRealStartWithoutGVisorIsNotAComposeError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in docker is a shell script")
	}
	partialInstance(t, "iso-start")
	cfg, err := config.Load("iso-start")
	if err != nil {
		t.Fatal(err)
	}
	calls := standInDocker(t, `{"runc":{}}`)
	cfg.Security.SandboxMode = "gvisor"
	_, serr := realStart(t.Context(), cfg, false)
	e := hostsetup.AsError(serr)
	if e == nil || e.Code != "QP-DOCKER-011" || !strings.Contains(e.Cause(), `no "runsc" runtime`) {
		t.Fatalf("start without gVisor: %v", serr)
	}
	cfg.Security.SandboxMode = "none"
	_, serr = realStart(t.Context(), cfg, false)
	if e := hostsetup.AsError(serr); e == nil || e.Code != "QP-INST-003" || !strings.Contains(e.Cause(), "Docker Compose ran") {
		t.Fatalf("a failing compose up: %v", serr)
	}
	data, _ := os.ReadFile(calls)
	if n := strings.Count(string(data), " up -d"); n != 1 {
		t.Errorf("compose up ran %d times, want once (with sandbox_mode none):\n%s", n, data)
	}
}
