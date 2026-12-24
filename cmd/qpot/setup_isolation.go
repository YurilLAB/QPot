package main

import (
	"context"
	"errors"

	"github.com/qpot/qpot/internal/config"
	"github.com/qpot/qpot/internal/hostsetup"
	"github.com/qpot/qpot/internal/security"
)

// gvisorInstallURL is gVisor's own installation page.
const gvisorInstallURL = "https://gvisor.dev/docs/user_guide/install/"

// sandboxAnswerText describes a security.sandbox_mode for the settings list.
func sandboxAnswerText(mode string) string {
	switch mode {
	case "none":
		return "standard Docker containers (weaker than gVisor)"
	case "kata":
		return "Kata Containers"
	}
	return "gVisor"
}

// sandboxName is what a stronger isolation is called in a sentence.
func sandboxName(mode string) string {
	if mode == "kata" {
		return "Kata Containers"
	}
	return "gVisor"
}

// settleIsolation makes sure, before anything is created or started, that
// this Docker can isolate the honeypots as the instance asks: gVisor unless
// told otherwise. Docker Desktop cannot, and Linux only can once gVisor is
// installed. Setup used to find out when it started the containers, with the
// instance already made.
//
// The isolation is never lowered silently. Only --sandbox none, or the
// owner's own answer in a terminal, selects standard containers; anything
// else stops here. cfg is nil for an instance that does not exist yet, whose
// answers are in a.
func settleIsolation(ctx context.Context, env *setupEnv, ask *prompter, o setupOptions, docker hostsetup.DockerState, a *setupAnswers, cfg *config.Config) *hostsetup.Error {
	env.say("\nChecking container isolation...")
	mode := func() string {
		if cfg != nil {
			return cfg.Security.SandboxMode
		}
		return a.Sandbox
	}
	if o.dryRun && (!docker.DaemonUp || docker.PermissionDenied) {
		env.say("  Docker has to run first; setup then checks that it can run %s.", sandboxAnswerText(mode()))
		return nil
	}
	accepted := false
	for explained := false; ; explained = true {
		want := cfg
		if want == nil {
			want = config.Default(a.Instance)
			applyAnswers(want, *a)
		}
		selected, err := env.isolation(ctx, want)
		if err == nil {
			reportIsolation(env, mode(), selected)
			if cfg != nil && !accepted && o.sandboxSet && o.sandbox != mode() {
				env.say("  Note: instance %q keeps security.sandbox_mode: %s; change it with qpot config%s.",
					termSafe(cfg.InstanceName), termSafe(mode()), iflagFor(cfg.InstanceName))
			}
			return nil
		}
		if ctx.Err() != nil {
			return hostsetup.E("QP-INT-001")
		}
		missing := hostsetup.AsError(err)
		if !errors.Is(err, security.ErrRuntimeNotRegistered) {
			return missing
		}
		wanted := sandboxName(mode())
		if o.sandboxSet && o.sandbox == "none" {
			// Only an existing instance gets here: a new one already asks
			// for standard containers, which every Docker has.
			env.say("  This Docker cannot run %s, which instance %q asks for.", wanted, termSafe(cfg.InstanceName))
			acceptStandardContainers(a, cfg)
			accepted = true
			continue
		}
		if !explained {
			explainMissingRuntime(env, mode(), docker.Desktop)
		} else {
			env.say("  Still not there: %s", termSafe(missing.Cause()))
		}
		if o.dryRun {
			env.say("  Setup would stop here and create nothing, unless you accept standard containers (--sandbox none).")
			return nil
		}
		if ask == nil {
			return missing.WithWhy("%s Setup created and started nothing.", missing.Cause()).
				WithFix("%s Or accept standard Docker containers, which isolate less, by adding --sandbox none: qpot setup --yes --sandbox none%s", stopFix(mode(), docker.Desktop), iflagFor(a.Instance))
		}
		env.say("")
		pick, aerr := askIsolation(ask, wanted, docker.Desktop)
		if aerr != nil {
			return aerr
		}
		switch pick {
		case "standard":
			acceptStandardContainers(a, cfg)
			accepted = true
			if cfg == nil {
				if serr := saveSetupState(*a); serr != nil {
					return hostsetup.E("QP-PERM-007").WithWhy("Setup could not save your answers.").Wrap(serr)
				}
			}
		case "stop":
			return missing.WithWhy("%s You chose to stop; setup created and started nothing.", missing.Cause()).
				WithFix("%s Then run qpot setup%s again; it continues from here.", stopFix(mode(), docker.Desktop), iflagFor(a.Instance))
		}
	}
}

// acceptStandardContainers records the owner's choice of standard Docker
// containers where the instance's settings live: its answers when it is new,
// its config otherwise (setup saves that before it starts anything).
func acceptStandardContainers(a *setupAnswers, cfg *config.Config) {
	a.Sandbox = "none"
	if cfg != nil {
		cfg.Security.SandboxMode = "none"
	}
}

// reportIsolation prints what the honeypots will run in.
func reportIsolation(env *setupEnv, mode string, selected security.RuntimeSelection) {
	switch {
	case selected.Fallback:
		env.say("  [WARN] Docker has no %s; security.sandbox_fallback: docker runs these honeypots in standard containers.", sandboxName(mode))
	case selected.Runtime == "":
		env.say("  [WARN] The honeypots will run in standard Docker containers, which isolate less than gVisor")
		env.say("         (security.sandbox_mode: none).")
	default:
		env.say("  [OK] Docker can run %s", sandboxRuntimeDescription(selected.Runtime))
	}
}

// explainMissingRuntime says in plain words what is missing, why it matters
// and how to get it on this kind of Docker.
func explainMissingRuntime(env *setupEnv, mode string, desktop bool) {
	name := sandboxName(mode)
	env.say("  [WARN] This Docker cannot run %s.", name)
	env.say("  QPot runs its honeypots inside %s by default. It keeps an attacker who breaks out", name)
	env.say("  of a honeypot away from the kernel of the machine Docker runs on.")
	switch {
	case desktop:
		env.say("  Docker Desktop has no %s. To use it, run QPot on a Linux computer or virtual", name)
		env.say("  machine with Docker Engine; that is also the better place for a sensor exposed")
		env.say("  to the internet.")
	case mode == "kata":
		env.say("  To add it, install Kata Containers on the Linux host that runs Docker (it needs KVM),")
		env.say("  register it as kata-runtime in /etc/docker/daemon.json and restart Docker.")
	default:
		env.say("  To add it, on the Linux host that runs Docker:")
		env.say("    1. install gVisor: %s", gvisorInstallURL)
		env.say("    2. sudo runsc install")
		env.say("    3. sudo systemctl restart docker")
	}
	env.say("  Without it, honeypots run in standard Docker containers. QPot's other limits stay")
	env.say("  on, but a flaw in the kernel is then enough to break out.")
}

// stopFix is the way to the isolation asked for, as one line.
func stopFix(mode string, desktop bool) string {
	switch {
	case desktop:
		return "Docker Desktop cannot run " + sandboxName(mode) + ": use a Linux computer or virtual machine with Docker Engine."
	case mode == "kata":
		return "Install Kata Containers on the Linux host that runs Docker, register kata-runtime in /etc/docker/daemon.json and restart Docker."
	}
	return "Install gVisor (" + gvisorInstallURL + "), run: sudo runsc install, then: sudo systemctl restart docker."
}

// askIsolation offers what can be done about a missing runtime. Stopping is
// the default: weaker isolation is only ever typed, never a bare Enter.
func askIsolation(ask *prompter, name string, desktop bool) (string, *hostsetup.Error) {
	opts := []choice{{"stop", "create nothing and stop here"}}
	if !desktop {
		opts[0].label = "create nothing and stop here, to install " + name + " first (recommended)"
		opts = append(opts, choice{"check", "look again, after you installed " + name + " in another terminal"})
	}
	opts = append(opts, choice{"standard", "go on with standard Docker containers: weaker isolation"})
	return ask.choose("What should setup do?", opts, "stop")
}
