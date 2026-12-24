package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/qpot/qpot/internal/config"
	"github.com/qpot/qpot/internal/hostsetup"
	"github.com/qpot/qpot/internal/instance"
	"github.com/qpot/qpot/internal/security"
)

// dockerHas stands in for the start check on a Docker with these runtimes:
// the same answers as instance.CheckSandbox, without a Docker.
func dockerHas(runtimes ...string) func(context.Context, *config.Config) (security.RuntimeSelection, error) {
	return func(_ context.Context, cfg *config.Config) (security.RuntimeSelection, error) {
		sb, err := security.NewSandbox(&cfg.Security)
		if err != nil {
			return security.RuntimeSelection{}, err
		}
		want, err := sb.Selection()
		if err != nil || want.Runtime == "" {
			return want, err
		}
		for _, r := range runtimes {
			if r == want.Runtime {
				return want, nil
			}
		}
		e := hostsetup.E("QP-DOCKER-011").WithWhy("this Docker daemon has no %q runtime (it has %q).", want.Runtime, runtimes)
		e.Err = security.ErrRuntimeNotRegistered
		return security.RuntimeSelection{}, e
	}
}

// standInDocker puts a docker on PATH that is healthy, has these runtimes
// registered and runs nothing. It returns the file its calls are logged to.
func standInDocker(t *testing.T, runtimes string) string {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls.log")
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %s
case "$*" in
  --version) echo 'Docker version 29.9.3, build 0000000' ;;
  "compose version"*) echo 2.40.0 ;;
  info*CgroupDriver*) echo '{"CgroupDriver":"systemd","MemoryLimit":true,"SwapLimit":true,"PidsLimit":true,"CPUCfsQuota":true}' ;;
  info*ServerVersion*) echo '29.9.3|/var/lib/docker|Ubuntu 26.04 LTS|true|true|true|true' ;;
  info*Runtimes*) echo '%s' ;;
  info*) echo /var/lib/docker ;;
  *" ps"*) ;;
  *) echo "stand-in docker refuses: $*" >&2; exit 1 ;;
esac
`, calls, runtimes)
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil { // #nosec G306 -- test stand-in must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	return calls
}

// nothingMade fails when setup left an instance behind.
func nothingMade(t *testing.T, name string, started bool, out string) {
	t.Helper()
	if _, err := os.Stat(config.Default(name).DataPath); !os.IsNotExist(err) {
		t.Errorf("setup left %s behind (%v)", config.Default(name).DataPath, err)
	}
	if started || strings.Contains(out, "Creating instance") {
		t.Errorf("setup went on without the isolation (started: %v):\n%s", started, out)
	}
}

// Setup without gVisor used to create the instance, fail to start it and
// blame Docker Compose, which never ran. Without questions it now stops
// before it creates anything, with the cause, the way to install gVisor and
// the exact command that accepts weaker isolation. Isolation is never
// lowered by itself.
func TestSetupStopsUnattendedWithoutGVisor(t *testing.T) {
	for _, noStart := range []bool{false, true} {
		env, out, started := testEnv(t, ready(), "", false)
		env.isolation = dockerHas("runc")
		o := setupOptions{instance: "iso1", instanceSet: true, yes: true, noStart: noStart, port: freePort(t), portSet: true, timeout: time.Second}
		err := hostsetup.AsError(runSetup(t.Context(), env, o))
		if err == nil || err.Code != "QP-DOCKER-011" || hostsetup.ExitStatus(err.Code) != 15 {
			t.Fatalf("err = %v\n%s", err, out)
		}
		nothingMade(t, "iso1", *started, out.String())
		if !strings.Contains(err.Cause(), `no "runsc" runtime`) || strings.Contains(err.Cause(), "Compose") {
			t.Errorf("Why: %s", err.Cause())
		}
		for _, want := range []string{gvisorInstallURL, "sudo runsc install", "isolate less", "qpot setup --yes --sandbox none -i iso1"} {
			if !strings.Contains(err.Remedy(), want) {
				t.Errorf("Fix lacks %q: %s", want, err.Remedy())
			}
		}

		// The command it names works, in place, and says what it gave up.
		out.Reset()
		o.sandbox, o.sandboxSet = "none", true
		if err := runSetup(t.Context(), env, o); err != nil {
			t.Fatalf("--sandbox none: %v\n%s", err, out)
		}
		cfg, lerr := config.Load("iso1")
		if lerr != nil || cfg.Security.SandboxMode != "none" || *started == noStart {
			t.Fatalf("mode %q, started %v, %v", cfg.Security.SandboxMode, *started, lerr)
		}
		if !strings.Contains(out.String(), "isolate less than gVisor") {
			t.Errorf("weaker isolation is not said:\n%s", out)
		}
	}
}

// With gVisor there nothing is asked and the default stays gVisor.
func TestSetupKeepsGVisorWhereDockerHasIt(t *testing.T) {
	env, out, started := testEnv(t, ready(), "", false)
	if err := runSetup(t.Context(), env, setupOptions{instance: "iso2", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second}); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	cfg, err := config.Load("iso2")
	if err != nil || cfg.Security.SandboxMode != "gvisor" || cfg.Security.SandboxFallback != "deny" || !*started {
		t.Fatalf("security %+v, started %v, %v", cfg.Security, *started, err)
	}
	if !strings.Contains(out.String(), "[OK] Docker can run gVisor (runsc)") {
		t.Errorf("output:\n%s", out)
	}
}

// Docker Desktop cannot run gVisor, so nobody is told to install it there.
func TestSetupOnDockerDesktop(t *testing.T) {
	d := ready()
	d.desktop = true
	env, out, started := testEnv(t, d, "", false)
	env.isolation = dockerHas("io.containerd.runc.v2", "runc")
	o := setupOptions{instance: "iso3", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second}
	err := hostsetup.AsError(runSetup(t.Context(), env, o))
	if err == nil || err.Code != "QP-DOCKER-011" {
		t.Fatalf("err = %v\n%s", err, out)
	}
	nothingMade(t, "iso3", *started, out.String())
	if text := out.String() + err.Remedy(); strings.Contains(text, "runsc install") || !strings.Contains(text, "Docker Desktop cannot run gVisor") ||
		!strings.Contains(err.Remedy(), "qpot setup --yes --sandbox none -i iso3") {
		t.Errorf("Fix: %s\n%s", err.Remedy(), out)
	}
	// In a terminal there is nothing to install and look for again.
	out.Reset()
	env.stdin, env.stdinTTY = strings.NewReader("\n\n3\ncheck\n2\n"), true
	if err := runSetup(t.Context(), env, o); err != nil {
		t.Fatalf("standard containers chosen: %v\n%s", err, out)
	}
	if strings.Count(out.String(), "is not one of the choices") != 2 {
		t.Errorf("Docker Desktop offers to look again:\n%s", out)
	}
}

// In a terminal the owner chooses. Enter stops with nothing made, the
// answers are offered again, and a gVisor installed meanwhile is found.
func TestSetupAsksWithoutGVisor(t *testing.T) {
	// recommended settings, go ahead, Enter at the isolation question
	env, out, started := testEnv(t, ready(), "\n\n\n", true)
	env.isolation = dockerHas("runc")
	o := setupOptions{instance: "iso4", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second}
	err := hostsetup.AsError(runSetup(t.Context(), env, o))
	if err == nil || err.Code != "QP-DOCKER-011" || !strings.Contains(err.Cause(), "You chose to stop") {
		t.Fatalf("Enter at the isolation question: %v\n%s", err, out)
	}
	nothingMade(t, "iso4", *started, out.String())
	for _, want := range []string{gvisorInstallURL, "sudo systemctl restart docker", "weaker isolation", "Your choice [stop]"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// Again: take the saved answers, look twice, and it is there.
	out.Reset()
	looks := 0
	env.isolation = func(ctx context.Context, cfg *config.Config) (security.RuntimeSelection, error) {
		if looks++; looks < 3 {
			return dockerHas("runc")(ctx, cfg)
		}
		return dockerHas("runc", "runsc")(ctx, cfg)
	}
	env.stdin = strings.NewReader("y\ny\ncheck\ncheck\n")
	if err := runSetup(t.Context(), env, setupOptions{timeout: time.Second}); err != nil {
		t.Fatalf("after installing gVisor: %v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "Last time setup stopped before it finished") || !strings.Contains(out.String(), "Still not there") {
		t.Errorf("output:\n%s", out)
	}
	if cfg, err := config.Load("iso4"); err != nil || cfg.Security.SandboxMode != "gvisor" || !*started {
		t.Fatalf("mode %q, started %v, %v", cfg.Security.SandboxMode, *started, err)
	}
}

// Standard containers are used only when they are chosen, and the choice
// survives a later stop.
func TestSetupStandardContainersByChoice(t *testing.T) {
	env, out, started := testEnv(t, ready(), "\n\nstandard\n", true)
	env.isolation = dockerHas("runc")
	env.memBytes = func() int64 { return 512 << 20 }
	o := setupOptions{instance: "iso5", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second}
	if err := runSetup(t.Context(), env, o); codeOf(err) != "QP-RES-001" {
		t.Fatalf("low memory after the choice: %v\n%s", err, out)
	}
	nothingMade(t, "iso5", *started, out.String())
	if a, ok := loadSetupState(); !ok || a.Sandbox != "none" {
		t.Fatalf("the choice was not kept: %+v %v", a, ok)
	}
	out.Reset()
	env.memBytes = func() int64 { return 8 << 30 }
	env.stdin = strings.NewReader("y\ny\n")
	if err := runSetup(t.Context(), env, setupOptions{timeout: time.Second}); err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "Isolation:         standard Docker containers (weaker than gVisor)") {
		t.Errorf("the saved choice is not shown:\n%s", out)
	}
	if cfg, err := config.Load("iso5"); err != nil || cfg.Security.SandboxMode != "none" || !*started {
		t.Fatalf("mode %q, started %v, %v", cfg.Security.SandboxMode, *started, err)
	}
}

// An instance an earlier version left half made (created, never startable)
// is not a dead end: setup says why it cannot start, changes nothing, and
// --sandbox none lets it start. Where Docker has gVisor the flag does not
// lower an existing instance.
func TestSetupExistingInstanceWithoutGVisor(t *testing.T) {
	env, out, started := testEnv(t, ready(), "", false)
	o := setupOptions{instance: "iso6", instanceSet: true, port: freePort(t), portSet: true, noStart: true, timeout: time.Second}
	if err := runSetup(t.Context(), env, o); err != nil {
		t.Fatalf("create: %v\n%s", err, out)
	}
	mode := func() string {
		cfg, err := config.Load("iso6")
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Security.SandboxMode
	}
	o = setupOptions{instance: "iso6", instanceSet: true, sandbox: "none", sandboxSet: true, timeout: time.Second}
	out.Reset()
	if err := runSetup(t.Context(), env, o); err != nil || mode() != "gvisor" || !strings.Contains(out.String(), "keeps security.sandbox_mode: gvisor") {
		t.Fatalf("with gVisor: %v, mode %s\n%s", err, mode(), out)
	}

	env.isolation = dockerHas("runc")
	*started = false
	o.sandboxSet = false
	if err := runSetup(t.Context(), env, o); codeOf(err) != "QP-DOCKER-011" || *started || mode() != "gvisor" {
		t.Fatalf("without gVisor: %v, started %v, mode %s", err, *started, mode())
	}
	o.sandboxSet = true
	if err := runSetup(t.Context(), env, o); err != nil || !*started || mode() != "none" {
		t.Fatalf("--sandbox none: %v, started %v, mode %s", err, *started, mode())
	}
}

// A dry run reports the problem and still changes nothing; a Docker that
// does not answer is no reason to offer weaker isolation; an unknown value
// is refused.
func TestSetupIsolationOtherCases(t *testing.T) {
	env, out, started := testEnv(t, ready(), "", true)
	env.isolation = dockerHas("runc")
	if err := runSetup(t.Context(), env, setupOptions{instance: "iso7", instanceSet: true, dryRun: true, timeout: time.Second}); err != nil {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "Setup would stop here") || !strings.Contains(out.String(), "nothing was changed") {
		t.Errorf("dry run output:\n%s", out)
	}
	nothingMade(t, "iso7", *started, out.String())

	env, out, started = testEnv(t, ready(), "\n\nstandard\n", true)
	env.isolation = func(context.Context, *config.Config) (security.RuntimeSelection, error) {
		return security.RuntimeSelection{}, hostsetup.E("QP-DOCKER-011").WithWhy("Docker did not provide a runtime registry.")
	}
	if err := runSetup(t.Context(), env, setupOptions{instance: "iso8", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second}); codeOf(err) != "QP-DOCKER-011" {
		t.Fatalf("unreadable runtimes: %v\n%s", err, out)
	}
	if strings.Contains(out.String(), "What should setup do?") {
		t.Errorf("weaker isolation offered without an answer from Docker:\n%s", out)
	}
	nothingMade(t, "iso8", *started, out.String())

	if err := runSetup(t.Context(), env, setupOptions{sandbox: "firejail", sandboxSet: true, timeout: time.Second}); codeOf(err) != "QP-INPUT-012" {
		t.Errorf("--sandbox firejail: %v", err)
	}
}

// The check setup runs is the one the start runs, against the docker
// command itself.
func TestSetupChecksTheRealDockerCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in docker is a shell script")
	}
	for _, c := range []struct{ runtimes, code string }{
		{`{"io.containerd.runc.v2":{},"runc":{}}`, "QP-DOCKER-011"},
		{`{"runc":{},"runsc":{}}`, ""},
	} {
		env, out, started := testEnv(t, ready(), "", false)
		env.isolation = instance.CheckSandbox
		calls := standInDocker(t, c.runtimes)
		err := runSetup(t.Context(), env, setupOptions{instance: "iso9", instanceSet: true, port: freePort(t), portSet: true, timeout: time.Second})
		if codeOf(err) != c.code || *started != (c.code == "") {
			t.Errorf("%s: %v, started %v\n%s", c.runtimes, err, *started, out)
		}
		if data, _ := os.ReadFile(calls); !strings.Contains(string(data), "Runtimes") || strings.Contains(string(data), "compose") && c.code != "" {
			t.Errorf("%s: docker calls:\n%s", c.runtimes, data)
		}
	}
}
