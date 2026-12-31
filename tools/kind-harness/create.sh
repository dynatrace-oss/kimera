#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tools/kind-harness/lib.sh
source "$(dirname "$0")/lib.sh"
build_harnessctl
cd "$root"
exec "$harnessctl" create
