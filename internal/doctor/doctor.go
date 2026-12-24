// Package doctor holds the read-only health checks behind `qpot doctor`,
// `qpot setup`'s reports and the web UI's GET /api/doctor: whether Docker is
// usable, whether the host has the memory and disk QPot needs, and whether a
// started instance's containers, database, control plane and web UI work.
//
// Nothing here installs, starts or changes anything. Every failed or warning
// check carries the error code that explains it (see internal/hostsetup and
// `qpot doctor --explain <code>`).
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/qpot/qpot/internal/config"
	"github.com/qpot/qpot/internal/database"
	"github.com/qpot/qpot/internal/diskguard"
	"github.com/qpot/qpot/internal/hostsetup"
	"github.com/qpot/qpot/internal/instance"
	"github.com/qpot/qpot/internal/security"
)

// Check is one line of a setup/doctor report. A failed or warning check
// carries the error code that explains it (qpot doctor --explain <code>).
type Check struct {
	Name   string `json:"name"`
	Level  string `json:"level"` // "ok", "warn", "fail"
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

// FirstFailCode returns the code of the first failed check, or "".
func FirstFailCode(cs []Check) string {
	for _, c := range cs {
		if c.Level == "fail" {
			if c.Code == "" {
				return "QP-BUG-001"
			}
			return c.Code
		}
	}
	return ""
}

// HostChecks verifies the host can run QPot before anything is changed. It
// runs the docker command as the current user, never with sudo.
func HostChecks(ctx context.Context) []Check {
	r := &hostsetup.ExecRunner{EUID: os.Geteuid()}
	return DockerChecks(hostsetup.DetectDocker(ctx, r, exec.LookPath), TotalMemoryBytes, hostsetup.FreeBytes)
}

// DockerChecks turns what DetectDocker found into report lines.
func DockerChecks(st hostsetup.DockerState, mem func() int64, free func(string) int64) []Check {
	var cs []Check
	switch {
	case !st.CLI:
		return append(cs, Check{"docker", "fail", "not installed - run 'qpot setup' to install it", "QP-DOCKER-001"})
	case st.Podman:
		return append(cs, Check{"docker", "fail", "the docker command is Podman, which QPot does not support", "QP-DOCKER-004"})
	}
	cs = append(cs, Check{Name: "docker", Level: "ok", Detail: "installed"})
	switch {
	case st.PermissionDenied:
		return append(cs, Check{"docker daemon", "fail",
			"your user may not use Docker - 'qpot setup' can add you to the docker group (root-equivalent)", "QP-PERM-004"})
	case !st.DaemonUp:
		return append(cs, Check{"docker daemon", "fail", "not running - start it (sudo systemctl start docker, or open Docker Desktop)", "QP-DOCKER-002"})
	case st.Server.Less(hostsetup.MinEngine):
		cs = append(cs, Check{"docker daemon", "fail", fmt.Sprintf("version %s is too old (QPot needs %s+)", st.Server, hostsetup.MinEngine), "QP-DOCKER-005"})
	default:
		cs = append(cs, Check{Name: "docker daemon", Level: "ok", Detail: "version " + st.Server.String()})
	}
	if st.Limits != nil {
		if missing := st.Limits.Missing(); len(missing) != 0 {
			cs = append(cs, Check{"resource limits", "warn",
				"Docker cannot apply " + strings.Join(missing, ", ") + " limits, so honeypots can exceed them", "QP-RES-006"})
		} else {
			cs = append(cs, Check{Name: "resource limits", Level: "ok", Detail: "Docker applies memory, swap, PID and CPU limits"})
		}
	}
	switch {
	case !st.Compose && st.ComposeV1:
		cs = append(cs, Check{"docker compose", "fail", "only docker-compose v1 found; QPot needs the Compose v2 plugin", "QP-COMPOSE-002"})
	case !st.Compose:
		cs = append(cs, Check{"docker compose", "fail", "Compose v2 plugin missing (install docker-compose-plugin, or run 'qpot setup')", "QP-COMPOSE-001"})
	case st.ComposeVersion.Less(hostsetup.MinCompose):
		cs = append(cs, Check{"docker compose", "fail", "version " + st.ComposeVersion.String() + " is too old", "QP-COMPOSE-002"})
	default:
		cs = append(cs, Check{Name: "docker compose", Level: "ok", Detail: "version " + st.ComposeVersion.String()})
	}

	if m := mem(); m > 0 {
		gibs := float64(m) / (1 << 30)
		c := Check{Name: "memory", Level: "ok", Detail: fmt.Sprintf("%.1f GiB (2 GiB+ recommended)", gibs)}
		switch {
		case gibs < 1:
			c.Level, c.Code = "fail", "QP-RES-001"
		case gibs < 2:
			c.Level, c.Code = "warn", "QP-RES-001"
		}
		cs = append(cs, c)
	}
	if home, err := os.UserHomeDir(); err == nil {
		if f := free(home); f > 0 {
			gibs := float64(f) / (1 << 30)
			c := Check{Name: "disk", Level: "ok", Detail: fmt.Sprintf("%.1f GiB free in %s (5 GiB+ recommended)", gibs, home)}
			switch {
			case gibs < 2:
				c.Level, c.Code = "fail", "QP-RES-002"
			case gibs < 5:
				c.Level, c.Code = "warn", "QP-RES-002"
			}
			cs = append(cs, c)
		}
	}
	return cs
}

// StoppedInstanceChecks are the instance checks for one that is not running.
// `qpot up` first checks that Docker has the isolation the settings ask for,
// so that check is made here too: without it a host without gVisor passed
// every host check and was then told to run a `qpot up` certain to refuse.
//
// The error is that refusal, with the Why and Fix of this case, or nil. A
// Docker that does not answer is left to the host checks.
func StoppedInstanceChecks(ctx context.Context, cfg *config.Config, startCommand string) ([]Check, *hostsetup.Error) {
	const name = "honeypot isolation"
	stopped := Check{"containers", "fail", "not running (" + startCommand + ")", "QP-INST-007"}
	selected, err := instance.CheckSandbox(ctx, cfg)
	if err != nil {
		e := hostsetup.AsError(err)
		if !errors.Is(err, security.ErrRuntimeNotRegistered) && e.Code != "QP-DOCKER-010" {
			return []Check{stopped}, nil
		}
		stopped.Detail = "not running; it cannot start with the isolation above"
		return []Check{{name, "fail", e.Cause(), e.Code}, stopped}, e
	}
	switch {
	case selected.Fallback:
		return []Check{{name, "warn", fmt.Sprintf("Docker cannot run %s; security.sandbox_fallback: docker starts the honeypots in standard containers", selected.Requested), "QP-DOCKER-011"}, stopped}, nil
	case selected.Runtime == "":
		return []Check{{Name: name, Level: "ok", Detail: "standard Docker containers (security.sandbox_mode: none)"}, stopped}, nil
	}
	return []Check{{Name: name, Level: "ok", Detail: fmt.Sprintf("Docker can run %s (%s)", selected.Requested, selected.Runtime)}, stopped}, nil
}

// ServiceStater reports the state of an instance's compose services
// (instance.Manager does).
type ServiceStater interface {
	ServiceStates(ctx context.Context) (map[string]instance.ServiceState, error)
}

// sandboxCheck consumes the manager's read-only observation of the actual
// owned containers. Registered daemon runtimes are not runtime proof.
func sandboxCheck(ctx context.Context, cfg *config.Config, mgr ServiceStater) Check {
	const name = "honeypot isolation"
	noEnabled := cfg != nil && len(cfg.GetEnabledHoneypots()) == 0
	observer, ok := mgr.(interface {
		SandboxStatus(context.Context) (instance.SandboxStatus, error)
	})
	if noEnabled && !ok {
		return Check{Name: name, Level: "ok", Detail: "no enabled honeypots require runtime verification"}
	}
	if !ok {
		return Check{name, "fail", "container runtime has not been verified by this control plane", "QP-DOCKER-011"}
	}
	observed, err := observer.SandboxStatus(ctx)
	if err != nil {
		code := "QP-DOCKER-011"
		var coded *hostsetup.Error
		if errors.As(err, &coded) && coded != nil {
			switch coded.Code {
			case "QP-DOCKER-010", "QP-DOCKER-011", "QP-DOCKER-012":
				code = coded.Code
			}
		}
		detail := hostsetup.E(code).Entry().Title
		if actual := observedSandboxDescription(observed); actual != "" {
			detail += "; observed " + actual
		}
		return Check{name, "fail", detail, code}
	}
	// Saved configuration may disable a service whose stop failed. Observe
	// physical containers before treating a no-honeypot deployment as empty.
	if noEnabled && len(observed.Services) == 0 {
		return Check{Name: name, Level: "ok", Detail: "no enabled or running honeypots require runtime verification"}
	}
	actual := observedSandboxDescription(observed)
	if !observed.Verified || observed.Runtime == "" || len(observed.Services) == 0 || actual == "" {
		return Check{name, "fail", "no running honeypot container runtime has been verified", "QP-DOCKER-011"}
	}
	detail := "verified " + actual

	if observed.Fallback {
		detail += fmt.Sprintf("; explicit Docker fallback for requested %q", observed.Requested)
		return Check{name, "warn", detail, "QP-DOCKER-011"}
	}
	return Check{Name: name, Level: "ok", Detail: detail}
}

// ContainmentChecks reports what a setting, or files an earlier version
// wrote, take away from the instance's containment. They need no Docker.
func ContainmentChecks(cfg *config.Config) []Check {
	var cs []Check
	if err := instance.CheckContainmentSettings(cfg); err != nil {
		var coded *hostsetup.Error
		detail, code := firstLine(err.Error()), "QP-INST-015"
		if errors.As(err, &coded) && coded != nil {
			detail, code = coded.Cause(), coded.Code
		}
		cs = append(cs, Check{"containment settings", "fail", detail, code})
	} else {
		detail := fmt.Sprintf("%d mandatory controls on every honeypot; egress guard on", len(config.MandatoryControls))
		ni := cfg.Security.NetworkIsolation
		if ni.AllowPrivateEgress && !ni.BlockOutbound {
			detail = fmt.Sprintf("%d mandatory controls on every honeypot; egress guard off by allow_private_egress (emulators only)", len(config.MandatoryControls))
		}
		cs = append(cs, Check{Name: "containment settings", Level: "ok", Detail: detail})
	}
	if cfg.WebUI.Enabled {
		switch err := cfg.WebUI.CheckExposure(); {
		case err != nil:
			cs = append(cs, Check{"web UI login", "fail", firstLine(err.Error()), "QP-WEB-005"})
		case cfg.WebUI.AuthMode() == "none":
			cs = append(cs, Check{"web UI login", "warn", "no login; any local user or process can manage this instance (set web_ui.qpot_id_auth: true)", "QP-WEB-005"})
		default:
			cs = append(cs, Check{Name: "web UI login", Level: "ok", Detail: cfg.WebUI.AuthMode()})
		}
	}
	switch {
	case instance.GeneratedFilesCarryQPotID(cfg):
		cs = append(cs, Check{"QPot ID in stored files", "fail", "the collector's files were written by an earlier version and contain the QPot ID", "QP-INST-016"})
	case !instance.BackupsScrubbed(cfg):
		cs = append(cs, Check{"QPot ID in stored files", "warn", "the log backups have not been checked for the QPot ID yet (done at the next qpot up)", "QP-INST-016"})
	default:
		cs = append(cs, Check{Name: "QPot ID in stored files", Level: "ok", Detail: "not in the collector's files or the log backups"})
	}
	return cs
}

// dataFreeBytes reads the free space of the disk that holds a folder for
// HealthChecks; tests replace it.
var dataFreeBytes = hostsetup.DataFreeBytes

// DiskGuardCheck reports the disk guard (see doc/disk-cleanup.md): the free
// space on the disk that holds the instance's honeypot logs against the
// guard's floor, and the honeypots the guard keeps stopped. free reads a
// folder's free space and whether it could be read (hostsetup.DataFreeBytes).
// It needs no Docker.
func DiskGuardCheck(cfg *config.Config, free func(string) (int64, bool)) Check {
	const name = "disk guard"
	minMB, resumeMB := cfg.Cleanup.DiskGuard()
	t := diskguard.FromMB(minMB, resumeMB)
	// A damaged state file lists nothing: the guard ignores it too.
	state, stateErr := diskguard.LoadState(diskguard.Path(cfg.DataPath))
	held := ""
	if state.Held() {
		held = strings.Join(state.Names(), ", ")
	}
	if !t.On() {
		detail := "off (cleanup.min_free_mb is 0): honeypots keep running when the disk fills up"
		if held != "" {
			return Check{name, "warn", detail + "; still stopped by it: " + held + " (qpot serve starts them)", "QP-RES-008"}
		}
		return Check{Name: name, Level: "ok", Detail: detail}
	}
	folder := filepath.Join(cfg.DataPath, "honeypots")
	n, known := free(folder)
	if !known {
		return Check{name, "warn", "the free space of " + cfg.DataPath + " cannot be read, so the guard does not stop honeypots when the disk fills up", "QP-RES-008"}
	}
	freeMB := n >> 20
	switch diskguard.Describe(t, diskguard.Reading{Free: n, Known: true}, state.Held()) {
	case diskguard.Low:
		detail := fmt.Sprintf("%d MB free in %s, below the %d MB floor: honeypots are kept stopped", freeMB, cfg.DataPath, minMB)
		if held != "" {
			detail += " (stopped by the guard: " + held + ")"
		}
		return Check{name, "fail", detail, "QP-RES-008"}
	case diskguard.Waiting:
		if n >= t.ResumeFree {
			return Check{name, "warn", fmt.Sprintf("%d MB free in %s; still stopped by the guard: %s (qpot serve starts them; if they stay stopped, see its log)",
				freeMB, cfg.DataPath, held), "QP-RES-008"}
		}
		return Check{name, "warn", fmt.Sprintf("%d MB free in %s; %s stay stopped until %d MB are free (qpot serve starts them then)",
			freeMB, cfg.DataPath, held, resumeMB), "QP-RES-008"}
	}
	detail := fmt.Sprintf("%d MB free in %s (honeypots stop below %d MB)", freeMB, cfg.DataPath, minMB)
	if stateErr != nil {
		return Check{name, "warn", detail + "; its state file is damaged and is ignored", "QP-RES-008"}
	}
	return Check{Name: name, Level: "ok", Detail: detail}
}

func observedSandboxDescription(observed instance.SandboxStatus) string {
	runtimes := make(map[string]bool)
	for _, runtime := range observed.Services {
		if runtime != "" {
			runtimes[runtime] = true
		}
	}
	values := make([]string, 0, len(runtimes))
	for runtime := range runtimes {
		values = append(values, strconv.Quote(runtime))
	}
	sort.Strings(values)
	switch len(values) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("runtime %s on %d honeypot containers", values[0], len(observed.Services))
	default:
		return fmt.Sprintf("runtimes %s on %d honeypot containers", strings.Join(values, ", "), len(observed.Services))
	}
}

// HealthChecks inspects a started instance: containers, database schema,
// control plane and web UI. controlPlanePID returns the pid of the instance's
// running control plane (0 when none runs); nil skips that check, as for an
// instance systemd runs.
func HealthChecks(ctx context.Context, cfg *config.Config, mgr ServiceStater, controlPlanePID func(*config.Config) int) []Check {
	var cs []Check
	// First: a missing database file is why a collector crash-loops.
	if c := GeoIPCheck(cfg); c.Name != "" {
		cs = append(cs, c)
	}
	// Next: a nearly full disk is why the disk guard keeps honeypots stopped.
	cs = append(cs, DiskGuardCheck(cfg, dataFreeBytes))
	guarded, _ := diskguard.LoadState(diskguard.Path(cfg.DataPath))
	states, err := mgr.ServiceStates(ctx)
	if err != nil {
		return append(cs, Check{"containers", "fail", firstLine(err.Error()), "QP-INST-007"})
	}
	svcCheck := func(name, svc string) {
		st, ok := states[svc]
		code := "QP-INST-008"
		if svc == "database" {
			code = "QP-INST-005"
		}
		switch {
		case !ok:
			cs = append(cs, Check{name, "fail", "not created", code})
		case st.State != "running":
			cs = append(cs, Check{name, "fail", st.State, code})
		case st.Health == "unhealthy":
			cs = append(cs, Check{name, "fail", "unhealthy", code})
		case st.Health == "starting":
			cs = append(cs, Check{name, "warn", "starting", "QP-INST-004"})
		default:
			detail := "running"
			if st.Health != "" {
				detail += " (" + st.Health + ")"
			}
			cs = append(cs, Check{Name: name, Level: "ok", Detail: detail})
		}
	}
	svcCheck("database", "database")
	svcCheck("collector", "collector")
	for _, hp := range cfg.GetEnabledHoneypots() {
		svcCheck("honeypot "+hp, hp)
		// One the disk guard stopped is down on purpose: say so, with the
		// code that explains it, instead of "exited".
		if st, ok := states[hp]; guarded.Has(hp) && (!ok || st.State != "running") {
			cs[len(cs)-1] = Check{"honeypot " + hp, "fail", "stopped by the disk guard: the disk is nearly full", "QP-RES-008"}
		}
		// Images without a shell carry no in-container healthcheck, so
		// "running" says nothing about whether they serve: probe their
		// published TCP ports from the host instead.
		if st, ok := states[hp]; ok && st.State == "running" {
			if ports := instance.HostProbePorts(cfg, hp); len(ports) > 0 {
				if !anyPortAccepts(ports) {
					cs[len(cs)-1] = Check{"honeypot " + hp, "fail", fmt.Sprintf("running, but not accepting connections on port %v", ports), "QP-INST-008"}
				} else {
					cs[len(cs)-1].Detail = "running (accepting connections)"
				}
			}
		}
	}

	cs = append(cs, sandboxCheck(ctx, cfg, mgr))
	cs = append(cs, ContainmentChecks(cfg)...)

	// The schema must exist or the collector drops every event.
	db, err := database.New(cfg.DatabaseClient())
	var sources *Check
	if err == nil {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = db.Connect(dctx)
		if err == nil {
			_, err = db.GetStats(dctx, time.Now().Add(-time.Hour))
			if counter, ok := db.(database.SharedSourceCounter); ok && err == nil {
				if shared, total, cerr := counter.CountSharedSources(dctx, time.Now().Add(-24*time.Hour)); cerr == nil {
					sources = SourceAddressCheck(shared, total)
				}
			}
			_ = db.Close()
		}
		cancel()
	}
	if err != nil {
		cs = append(cs, Check{"database schema", "fail", "not ready: " + firstLine(err.Error()), "QP-INST-005"})
	} else {
		cs = append(cs, Check{Name: "database schema", Level: "ok", Detail: "events table present"})
	}
	if sources != nil {
		cs = append(cs, *sources)
	}

	if controlPlanePID != nil {
		if pid := controlPlanePID(cfg); pid != 0 {
			cs = append(cs, Check{Name: "control plane", Level: "ok", Detail: fmt.Sprintf("running (pid %d)", pid)})
		} else {
			cs = append(cs, Check{"control plane", "fail",
				"not running - web UI, intelligence and HiFi resets are off (qpot up -d / qpot serve)", "QP-WEB-003"})
		}
	}
	if cfg.WebUI.Enabled {
		cs = append(cs, WebUICheck(ctx, cfg))
	}
	return cs
}

// SourceAddressCheck reports whether the honeypots see their visitors' own
// addresses. shared is how many of the last day's total events came from one
// of Docker's addresses instead (the collector marks them): connections from
// this host, or every connection on a Docker that forwards ports without its
// packet-filter rules. nil when there is nothing to judge by.
func SourceAddressCheck(shared, total int64) *Check {
	const name = "source addresses"
	switch {
	case total <= 0:
		return nil
	case shared == 0:
		return &Check{Name: name, Level: "ok", Detail: fmt.Sprintf("the visitors' own (%d events in the last day)", total)}
	}
	percent := float64(shared) * 100 / float64(total)
	detail := fmt.Sprintf("%.0f%% of the last day's events (%d of %d) arrived from Docker's own address, not the visitor's", percent, shared, total)
	if percent < 1 {
		detail = fmt.Sprintf("%d of the last day's %d events arrived from Docker's own address, not the visitor's", shared, total)
	}
	return &Check{name, "warn", detail, "QP-NET-015"}
}

// WebUICheck confirms the web UI answering on the configured port is THIS
// instance's: a bare "something answered" passed while another instance's UI
// held the port and this one's control plane had failed to bind.
func WebUICheck(ctx context.Context, cfg *config.Config) Check {
	base := fmt.Sprintf("http://%s/", net.JoinHostPort(webHost(cfg.WebUI.BindAddr), fmt.Sprint(cfg.WebUI.Port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"api/status", nil)
	if err != nil {
		return Check{"web UI", "fail", err.Error(), "QP-WEB-002"}
	}
	// Only ever sent to this host's own address for the instance's web UI.
	req.Header.Set("X-QPot-ID", cfg.QPotID)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return Check{"web UI", "fail", "no answer on " + base, "QP-WEB-002"}
	}
	defer resp.Body.Close()
	var st struct {
		Instance string `json:"instance"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st) != nil ||
		st.Instance != cfg.InstanceName {
		return Check{"web UI", "fail", fmt.Sprintf("%s answers, but not as instance %q (port taken by something else?)", base, cfg.InstanceName), "QP-WEB-002"}
	}
	return Check{Name: "web UI", Level: "ok", Detail: base}
}

func webHost(bind string) string {
	if bind == "" || bind == "0.0.0.0" || bind == "::" {
		return "127.0.0.1"
	}
	return bind
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// anyPortAccepts reports whether a TCP connection to any of the host ports on
// loopback succeeds.
func anyPortAccepts(ports []int) bool {
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), 2*time.Second)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

// GeoIPCheck reports a configured GeoIP database the collector cannot open
// (it then refuses to start). Paths under /data are the instance data dir.
// It returns the zero Check when no database is configured.
func GeoIPCheck(cfg *config.Config) Check {
	host := GeoIPFile(cfg)
	if host == "" {
		return Check{}
	}
	if _, err := os.Stat(host); err != nil {
		return Check{"geoip database", "fail", fmt.Sprintf("%s missing (the collector cannot start); run: qpot geoip update -i %s", host, cfg.InstanceName), "QP-INST-006"}
	}
	return Check{Name: "geoip database", Level: "ok", Detail: filepath.Base(host)}
}

// GeoIPFile returns where on the host the instance's GeoIP database is (the
// collector sees the data path at /data), or "" when none is configured.
func GeoIPFile(cfg *config.Config) string {
	p := cfg.Collector.GeoIPDBPath
	if p == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(p, "/data/"); ok {
		return filepath.Join(cfg.DataPath, filepath.FromSlash(rest))
	}
	return p
}
