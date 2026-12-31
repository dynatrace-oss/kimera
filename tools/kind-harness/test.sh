#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tools/kind-harness/lib.sh
source "$(dirname "$0")/lib.sh"
build_harnessctl
cd "$root"
if rg_hits=$(grep -rn 't\.Parallel()' controller/kindharness/behavioral controller/kindharness/epilogue 2>/dev/null); then
    printf 't.Parallel is forbidden in the kind suites:\n%s\n' "$rg_hits" >&2
    exit 1
fi
name=$("$harnessctl" runtime-name)
export CLUSTER="$name"
output="$root/tmp/kind-harness-runtime/$name/artifacts/test-output.jsonl"
"$harnessctl" refresh-controller-token
cd "$root/controller"
GOPROXY=off go test -json -tags kindharness -count=1 -timeout 30m ./kindharness/behavioral/ | tee -a "$output"
"$harnessctl" mark-phase
GOPROXY=off go test -json -tags kindharness -count=1 -timeout 30m ./kindharness/epilogue/ | tee -a "$output"
