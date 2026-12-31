# shellcheck shell=bash
# Shared setup of the kind harness wrappers: repository root and a freshly built harnessctl.
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
harnessctl="$root/tmp/kind-harness/bin/harnessctl"
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly

build_harnessctl() {
    (cd "$root/controller" && GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly go build -o "$harnessctl" ./cmd/harnessctl)
}
