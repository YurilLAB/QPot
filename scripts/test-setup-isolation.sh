#!/usr/bin/env bash
# Default setup on a Docker that has no gVisor: what a new user has on Docker
# Desktop, or on Linux with only Docker Engine installed. QPot asks for gVisor
# by default, so `qpot setup` must notice before it creates anything, say what
# is missing and how to go on, and never lower the isolation by itself. Once
# it created the instance first and then blamed Docker Compose.
#
# Usage: scripts/test-setup-isolation.sh <qpot binary>
#
# It needs a Docker without gVisor (CI's runner has one). It starts no
# container and pulls no image, and keeps everything in a temporary home.
set -euo pipefail

qpot=$(realpath "${1:?usage: test-setup-isolation.sh <qpot binary>}")

if ! runtimes=$(docker info --format '{{json .Runtimes}}'); then
  echo "test-setup-isolation: Docker does not answer" >&2
  exit 1
fi
if [[ $runtimes == *'"runsc"'* ]]; then
  echo "test-setup-isolation: this Docker has gVisor (runsc); the test needs one without it" >&2
  exit 1
fi

HOME=$(mktemp -d)
export HOME
trap 'rm -rf "$HOME"' EXIT
out="$HOME/output.txt"

fail() {
  echo "FAIL: $*" >&2
  sed 's/^/  | /' "$out" >&2
  exit 1
}
# run <expected exit status> <command...>: runs without a terminal and keeps
# the output.
run() {
  local want=$1 rc=0
  shift
  "$@" >"$out" 2>&1 </dev/null || rc=$?
  [ "$rc" = "$want" ] || fail "'${*:2}' exited $rc, want $want"
}
has() { [[ $(<"$out") == *"$1"* ]] || fail "the output lacks: $1"; }
lacks() { [[ $(<"$out") != *"$1"* ]] || fail "the output has: $1"; }

echo "1. Setup without questions stops, says why, and leaves nothing behind"
run 15 "$qpot" setup --yes --no-geoip -i ci-iso
has 'ERROR QP-DOCKER-011'
has 'no "runsc" runtime'
has 'https://gvisor.dev/docs/user_guide/install/'
has 'qpot setup --yes --sandbox none -i ci-iso'
lacks 'Docker Compose'
lacks 'Creating instance'
[ ! -e "$HOME/.qpot/instances/ci-iso" ] || fail "setup created the instance"

echo "2. No --yes and no terminal is the same"
run 15 "$qpot" setup --no-geoip -i ci-iso
has 'ERROR QP-DOCKER-011'
[ ! -e "$HOME/.qpot/instances/ci-iso" ] || fail "setup created the instance"

echo "3. The command it names is accepted, and says the isolation is weaker"
run 0 "$qpot" setup --yes --sandbox none -i ci-iso --no-geoip --no-start
has 'isolate less than gVisor'
grep -Eq '^[[:space:]]*sandbox_mode: none$' "$HOME/.qpot/instances/ci-iso/config.yaml" || fail "sandbox_mode is not none"

echo "4. An instance that still asks for gVisor: doctor names that, not 'qpot up'"
run 0 "$qpot" instance create ci-old
run 15 "$qpot" doctor -i ci-old
has 'ERROR QP-DOCKER-011'
has 'qpot setup --sandbox none'
lacks 'qpot up'

echo "5. ... and setup neither changes nor starts it"
run 15 "$qpot" setup --yes --no-geoip -i ci-old
grep -Eq '^[[:space:]]*sandbox_mode: gvisor$' "$HOME/.qpot/instances/ci-old/config.yaml" || fail "setup changed the isolation by itself"

for name in ci-iso ci-old; do
  ids=$(docker ps --all --quiet --filter "label=qpot.instance=$name")
  [ -z "$ids" ] || fail "containers were created for $name: $ids"
done
echo "Setup without gVisor: OK"
