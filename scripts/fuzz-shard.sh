#!/usr/bin/env bash
# Fuzz one share of the fuzz targets. Every target in the repository belongs to
# exactly one share, so shares 1/N to N/N together run all of them.
#
# Usage: scripts/fuzz-shard.sh <share>/<shares> <seconds per target> <crash folder>
#
# Fails when a target crashes, hangs or does not finish, after running the rest
# of the share. Inputs that crash a target are copied to the crash folder, each
# as soon as it is found, so a job that is stopped later still has them.
set -uo pipefail

usage="usage: fuzz-shard.sh <share>/<shares> <seconds per target> <crash folder>"
share=${1:?$usage}
seconds=${2:?$usage}
crashes=${3:?$usage}
if ! [[ $share =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
  echo "::error::'$share' is not a share such as 2/10" >&2
  exit 2
fi
part=${BASH_REMATCH[1]} parts=${BASH_REMATCH[2]}
if ! [[ $seconds =~ ^[1-9][0-9]{0,3}$ ]]; then
  echo "::error::'$seconds' is not a number of seconds from 1 to 9999" >&2
  exit 2
fi

# "<package> <FuzzName>", in one fixed order so that the shares do not overlap.
mapfile -t all < <(
  grep -roE '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' . |
    sed -E 's|^(.*)/[^/]+:func (.*)$|\1 \2|' | LC_ALL=C sort -u
)
if ((${#all[@]} == 0)); then
  echo "::error::found no fuzz targets" >&2
  exit 2
fi
targets=()
for i in "${!all[@]}"; do
  if ((i % parts == part - 1)); then targets+=("${all[i]}"); fi
done
echo "Share $share: ${#targets[@]} of ${#all[@]} targets, ${seconds}s each"

# Go does not stop a target that hangs on one input, so timeout does. The extra
# time is for compiling and for running the known inputs first.
run_one() {
  timeout --kill-after=30 "$((seconds + 600))" \
    go test "$1" -run '^$' -fuzz "^$2\$" -fuzztime "${seconds}s" 2>&1
}

# A worker that is still busy when the time is up ends with "context deadline
# exceeded" although nothing is wrong. That is worth one more try, but a crash
# (a panic, or an input written to testdata) is not.
is_flake() {
  grep -q 'context deadline exceeded' <<<"$1" &&
    ! grep -qE 'panic:|Failing input written|runtime error' <<<"$1"
}

# Go writes a crashing input to <package>/testdata/fuzz/<FuzzName>/. The ones
# in git are known inputs; anything else is new.
save_crashes() {
  git ls-files --others -- "$1/testdata/fuzz/$2" | while IFS= read -r input; do
    mkdir -p "$crashes/$(dirname "$input")"
    cp "$input" "$crashes/$input"
    echo "::error::$2 crashed; its input is in the fuzz-crashers artifact as $input"
  done
}

failed=()
for target in "${targets[@]}"; do
  read -r pkg fn <<<"$target"
  echo "::group::$pkg $fn"
  out=$(run_one "$pkg" "$fn")
  rc=$?
  echo "$out"
  if ((rc != 0)) && is_flake "$out"; then
    echo "::warning::$fn hit the fuzzing deadline; trying once more"
    out=$(run_one "$pkg" "$fn")
    rc=$?
    echo "$out"
  fi
  echo "::endgroup::"
  ((rc == 0)) && continue
  failed+=("$pkg $fn")
  if ((rc == 124 || rc == 137)); then
    echo "::error::fuzz target $fn did not finish; it may hang on an input"
  else
    echo "::error::fuzz target $fn FAILED"
  fi
  save_crashes "$pkg" "$fn"
done

if ((${#failed[@]} > 0)); then
  echo "Failed targets:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "All ${#targets[@]} targets passed"
