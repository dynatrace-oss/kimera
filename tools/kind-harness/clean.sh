#!/usr/bin/env bash
# Usage: clean.sh [cluster]. Without a runtime state nothing was created.
set -euo pipefail
# shellcheck source=tools/kind-harness/lib.sh
source "$(dirname "$0")/lib.sh"
cd "$root"
[[ -x $harnessctl ]] || build_harnessctl
cluster=${1:-${CLUSTER:-}}
if [[ -n $cluster && ! -f $root/tmp/kind-harness-runtime/$cluster/state.json ]]; then
    printf 'no runtime state for %s; nothing was created\n' "$cluster"
    exit 0
fi
exec "$harnessctl" clean ${cluster:+--cluster-name "$cluster"}
