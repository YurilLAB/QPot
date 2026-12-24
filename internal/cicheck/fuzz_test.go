package cicheck

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type fuzzWorkflow struct {
	On struct {
		Dispatch struct {
			Inputs map[string]struct {
				Default string `yaml:"default"`
			} `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
	} `yaml:"on"`
	Jobs map[string]struct {
		Timeout  int `yaml:"timeout-minutes"`
		Strategy struct {
			FailFast *bool               `yaml:"fail-fast"`
			Matrix   map[string][]string `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			Name string            `yaml:"name"`
			If   string            `yaml:"if"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			With map[string]string `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// repoFuzzTargets lists "<package folder> <FuzzName>" for the whole repository.
func repoFuzzTargets(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	declared := regexp.MustCompile(`(?m)^func (Fuzz[A-Za-z0-9_]+)`)
	var targets []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		pkg, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, m := range declared.FindAllSubmatch(data, -1) {
			targets = append(targets, "./"+filepath.ToSlash(pkg)+" "+string(m[1]))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(targets)
	return slices.Compact(targets)
}

// The nightly run once had one job for all targets. It ran out of time every
// night, so it never reached the last ones and never reported a result.
func TestExtendedFuzzingFitsItsTimeLimit(t *testing.T) {
	var w fuzzWorkflow
	if err := yaml.Unmarshal(readRepo(t, ".github/workflows/fuzz.yml"), &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["extended-fuzz"]
	if !ok {
		t.Fatal("fuzz.yml has no extended-fuzz job")
	}
	shares := job.Strategy.Matrix["share"]
	for i, share := range shares {
		if want := fmt.Sprintf("%d/%d", i+1, len(shares)); share != want {
			t.Errorf("share %d is %q, want %q: some targets would not run", i+1, share, want)
		}
	}
	if len(shares) == 0 || job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		t.Error("the shares must run side by side, each to its end (fail-fast: false)")
	}
	seconds, err := strconv.Atoi(w.On.Dispatch.Inputs["fuzztime"].Default)
	if err != nil {
		t.Fatalf("default fuzztime: %v", err)
	}
	targets := len(repoFuzzTargets(t))
	perShare := (targets + len(shares) - 1) / max(len(shares), 1)
	// A minute for each target to compile and replay its known inputs, and ten
	// for checking out and setting up Go.
	need := time.Duration(perShare)*time.Duration(seconds+60)*time.Second + 10*time.Minute
	if limit := time.Duration(job.Timeout) * time.Minute; need > limit {
		t.Errorf("%d targets in %d shares need about %s each, but the limit is %s: add shares", targets, len(shares), need, limit)
	}
	if !strings.Contains(string(readRepo(t, ".github/workflows/fuzz.yml")), "|| '"+strconv.Itoa(seconds)+"'") {
		t.Error("the nightly run and the default of a manual run differ")
	}

	runs, uploads := false, false
	for _, step := range job.Steps {
		runs = runs || strings.Contains(step.Run, `scripts/fuzz-shard.sh "$SHARE" "$FUZZTIME" "$RUNNER_TEMP/fuzz-crashers"`)
		uploads = uploads || (strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.If == "always()" && strings.HasSuffix(step.With["path"], "/fuzz-crashers"))
	}
	if !runs || !uploads {
		t.Errorf("runs the share: %v; uploads crashing inputs even when the job is stopped: %v", runs, uploads)
	}
}

// fuzzShard runs scripts/fuzz-shard.sh in dir with a stand-in for go.
func fuzzShard(t *testing.T, dir, script, fakeGo string, args ...string) (string, int) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/bash\n"+fakeGo), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func fuzzShardScript(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fuzzing workflow runs on Linux")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "fuzz-shard.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return script
}

func TestFuzzSharesRunEveryTargetOnce(t *testing.T) {
	script := fuzzShardScript(t)
	const shares = 10
	var ran []string
	for i := 1; i <= shares; i++ {
		// go test <package> -run ^$ -fuzz ^<name>$ ...
		out, code := fuzzShard(t, filepath.Join("..", ".."), script, `echo "RAN $2 $6"`, fmt.Sprintf("%d/%d", i, shares), "1", t.TempDir())
		if code != 0 {
			t.Fatalf("share %d exited %d: %s", i, code, out)
		}
		for _, m := range regexp.MustCompile(`(?m)^RAN (\S+) \^(\w+)\$$`).FindAllStringSubmatch(out, -1) {
			ran = append(ran, m[1]+" "+m[2])
		}
	}
	slices.Sort(ran)
	if want := repoFuzzTargets(t); !slices.Equal(ran, want) {
		t.Errorf("the shares ran %d targets, the repository has %d", len(ran), len(want))
	}
}

func TestFuzzShareReportsCrashes(t *testing.T) {
	script := fuzzShardScript(t)
	repo := t.TempDir()
	seed := filepath.Join(repo, "pkg", "testdata", "fuzz", "FuzzB", "known")
	if err := os.MkdirAll(filepath.Dir(seed), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		seed: "known", filepath.Join(repo, "pkg", "x_test.go"): "package pkg\n\nfunc FuzzA(f *testing.F) {}\nfunc FuzzB(f *testing.F) {}\nfunc FuzzC(f *testing.F) {}\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}

	const crash = `if [ "$6" = '^FuzzB$' ]; then
  echo crashing > pkg/testdata/fuzz/FuzzB/new
  echo "Failing input written to testdata/fuzz/FuzzB/new; context deadline exceeded"; exit 1
fi
echo "ran $6"`
	crashes := t.TempDir()
	out, code := fuzzShard(t, repo, script, crash, "1/1", "1", crashes)
	if code != 1 || !strings.Contains(out, "fuzz target FuzzB FAILED") || strings.Contains(out, "trying once more") {
		t.Errorf("a crash gave exit %d: %s", code, out)
	}
	if !strings.Contains(out, "ran ^FuzzC$") {
		t.Errorf("the targets after a crash did not run: %s", out)
	}
	saved := filepath.Join(crashes, "pkg", "testdata", "fuzz", "FuzzB")
	if data, err := os.ReadFile(filepath.Join(saved, "new")); err != nil || string(data) != "crashing\n" {
		t.Errorf("the crashing input was not saved: %q %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(saved, "known")); !os.IsNotExist(err) {
		t.Error("a known input was reported as a crash")
	}

	// One missed deadline is tried again; two are a failure.
	marker := filepath.Join(t.TempDir(), "tried")
	flake := `if [ "$6" = '^FuzzA$' ] && [ ! -e '` + marker + `' ]; then touch '` + marker + `'; echo "context deadline exceeded"; exit 1; fi`
	if out, code := fuzzShard(t, repo, script, flake, "1/1", "1", t.TempDir()); code != 0 || !strings.Contains(out, "trying once more") {
		t.Errorf("one missed deadline gave exit %d: %s", code, out)
	}
	if out, code := fuzzShard(t, repo, script, `echo "context deadline exceeded"; exit 1`, "1/1", "1", t.TempDir()); code != 1 {
		t.Errorf("repeated missed deadlines gave exit %d: %s", code, out)
	}
	for _, args := range [][]string{{"0/3", "1"}, {"4/3", "1"}, {"1", "1"}, {"1/3", "2m"}, {"1/3", "0"}} {
		if out, code := fuzzShard(t, repo, script, "exit 0", args[0], args[1], t.TempDir()); code != 2 {
			t.Errorf("%v gave exit %d: %s", args, code, out)
		}
	}
}
