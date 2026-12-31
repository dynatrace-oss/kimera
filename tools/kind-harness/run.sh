#!/usr/bin/env bash
# Supervised lifecycle: create, test, clean, with the reaper watching this shell.
set -euo pipefail
# shellcheck source=tools/kind-harness/lib.sh
source "$(dirname "$0")/lib.sh"
export KIMERA_KIND_SESSION_PID=$$
if [[ -z ${CLUSTER:-} ]]; then
    CLUSTER=kimera-it-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
fi
export CLUSTER

cleanup() { bash "$root/tools/kind-harness/clean.sh" "$CLUSTER"; }
on_exit() {
    local status=$?
    cleanup || { [[ $status -ne 0 ]] || status=1; }
    exit "$status"
}
# Re-raise so the caller observes death by signal, never a clean exit.
on_signal() {
    trap - EXIT
    cleanup || true
    trap - "$1"
    kill -s "$1" $$
}
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

bash "$root/tools/kind-harness/create.sh"
bash "$root/tools/kind-harness/test.sh"
