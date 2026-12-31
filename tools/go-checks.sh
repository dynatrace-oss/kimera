#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
if [[ -n ${ENVTEST_ARCHIVE:-} && $ENVTEST_ARCHIVE != /* ]]; then ENVTEST_ARCHIVE="$PWD/$ENVTEST_ARCHIVE"; fi
cache="$root/tmp/go-checks"
work=$(mktemp -d /tmp/kimera-go.XXXXXXXXXX)
trap 'rm -rf "$work"' EXIT

die() { printf '%s\n' "$*" >&2; exit 1; }
export GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly GO111MODULE=on
export GO_TELEMETRY_CHILD=2 # Disable the pinned toolchain's telemetry sidecar for this process.
unset GOOS GOARCH GOCACHEPROG GOPACKAGESDRIVER
if [[ $1 != go-provision ]]; then
    export GOPROXY=off GOSUMDB=off GONOPROXY=none GOPRIVATE='' GOVCS='*:off'
fi

cd "$root/controller"
[[ -s go.mod && -s go.sum ]] || die 'Missing controller/go.mod or controller/go.sum'
pin=$(awk '/^toolchain / {print $2}' go.mod)
[[ $pin =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ && $(go env GOVERSION) == "$pin" ]] || die "Expected local toolchain: $pin"
host=$(go env GOHOSTOS)-$(go env GOHOSTARCH)
envtest="envtest-v1.35.0-$host.tar.gz"
envtest_floor="envtest-v1.30.3-$host.tar.gz"
lint="golangci-lint-2.15.0-$host"
imports=golang.org/x/tools/cmd/goimports
scanner=golang.org/x/vuln/cmd/govulncheck
cgen=sigs.k8s.io/controller-tools/cmd/controller-gen
imports_version=v0.53.0
scanner_version=v1.10.0
cgen_version=v0.20.1

verify_archive() {
    local sum
    sum=$(awk -v name="$1" '$2 == name {print $1}' "$root/tools/go-archives.sha256")
    [[ -n $sum ]] || die "No archive pin for $1"
    (cd "$2" && printf '%s  %s\n' "$sum" "$1" | shasum -a 256 -c -)
}

verify_tool() {
    local bin="$cache/${1##*/}"
    [[ -x $bin ]] || die "Missing $bin. Run make go-provision"
    go version -m -json "$bin" | jq -e --arg p "$1" --arg v "$2" --arg go "$pin" \
        '.Path == $p and .Main.Version == $v and .GoVersion == $go' >/dev/null || die "Expected $1@$2 built with $pin"
}

# generate_rbac regenerates every RBAC/admission artifact of the permission matrix.
# rbacgen renders the matrix-owned artifacts; controller-gen renders each ClusterRole.
# opregistrygen runs immediately after the matrix admission regeneration in both modes:
# rbacgen cleans config/admission, so the operation-registry artifacts must be rewritten
# after it for config/admission to hold one deterministic final state.
generate_rbac() {
    local cdir="$1" doc="$2" role pkg tmpd
    tmpd=$(mktemp -d /tmp/kimera-rbacgen.XXXXXXXXXX)
    (
        set -e
        cd "$cdir"
        go run ./cmd/rbacgen config/rbac/permission-matrix.yaml . "$doc"
        while read -r role pkg; do
            case "$role" in '' | \#*) continue ;; esac
            "$cache/controller-gen" "rbac:roleName=$role" "paths=./$pkg" "output:rbac:artifacts:config=$tmpd"
            mv "$tmpd/role.yaml" "config/rbac/clusterrole-$role.yaml"
        done <config/rbac/generated-roles.txt
        go run ./cmd/opregistrygen config/rbac/permission-matrix.yaml .
    )
    rm -rf "$tmpd"
}

case "$1" in
go-provision)
    mkdir -p "$cache"
    # Tidy loads all build tags and dependencies' tests without rewriting the module.
    go mod tidy -diff
    # Offline modes list every module of the build graph, so the module cache must hold all of it.
    sums=$(mktemp)
    cp go.sum "$sums"
    go mod download all
    cp "$sums" go.sum
    rm -f "$sums"
    GOBIN="$cache" go install "$imports@$imports_version"
    GOBIN="$cache" go install "$scanner@$scanner_version"
    GOBIN="$cache" go install "$cgen@$cgen_version"
    for name in "$envtest" "$envtest_floor" "$lint.tar.gz"; do
        if [[ $name == "$envtest" && -n ${ENVTEST_ARCHIVE:-} ]]; then
            cp "$ENVTEST_ARCHIVE" "$work/$name"
        elif [[ -f $cache/$name ]]; then
            verify_archive "$name" "$cache"
            continue
        else
            repo=kubernetes-sigs/controller-tools
            release="${name%-$host.tar.gz}"
            if [[ $name == "$lint.tar.gz" ]]; then repo=golangci/golangci-lint; release=v2.15.0; fi
            curl -fsSL --retry 3 "https://github.com/$repo/releases/download/$release/$name" -o "$work/$name"
        fi
        verify_archive "$name" "$work"
        mv "$work/$name" "$cache/$name"
    done
    ;;
go-generate)
    verify_tool "$cgen" "$cgen_version"
    verify_tool "$imports" "$imports_version"
    "$cache/controller-gen" object paths=./api/...
    # controller-gen emits the metav1 import unaliased; normalize generated files so the
    # tree is goimports-clean end to end.
    "$cache/goimports" -w api/
    "$cache/controller-gen" crd paths=./api/... output:crd:dir=config/crd/bases
    go run ./cmd/apiref config/crd/bases "$root/docs/architecture/lifecycle-api-reference.md"
    generate_rbac "$root/controller" "$root/docs/architecture/permission-matrix.md"
    ;;
go-check)
    verify_tool "$imports" "$imports_version"
    verify_tool "$cgen" "$cgen_version"
    verify_archive "$envtest" "$cache"
    verify_archive "$envtest_floor" "$cache"
    verify_archive "$lint.tar.gz" "$cache"
    tar -xzf "$cache/$envtest" -C "$work"
    tar -xzf "$cache/$lint.tar.gz" -C "$work" "$lint/golangci-lint"
    cp -R "$root/controller" "$work/copy"
    (cd "$work/copy" && "$cache/controller-gen" object paths=./api/... && "$cache/goimports" -w api/ \
        && "$cache/controller-gen" crd paths=./api/... output:crd:dir=config/crd/bases)
    diff -r "$work/copy/api" "$root/controller/api" || die 'Generated deepcopy is stale; run bash tools/go-checks.sh go-generate'
    diff -r "$work/copy/config/crd/bases" "$root/controller/config/crd/bases" || die 'Generated CRDs are stale; run bash tools/go-checks.sh go-generate'
    (cd "$work/copy" && go run ./cmd/apiref config/crd/bases "$work/reference.md")
    diff "$work/reference.md" "$root/docs/architecture/lifecycle-api-reference.md" || die 'Generated API reference is stale; run bash tools/go-checks.sh go-generate'
    generate_rbac "$work/copy" "$work/permission-matrix.md"
    diff -r "$work/copy/config/rbac" "$root/controller/config/rbac" || die 'Generated RBAC artifacts are stale; run bash tools/go-checks.sh go-generate'
    diff -r "$work/copy/config/admission" "$root/controller/config/admission" || die 'Generated admission artifacts are stale; run bash tools/go-checks.sh go-generate'
    diff -r "$work/copy/internal/rbacmarkers" "$root/controller/internal/rbacmarkers" || die 'Generated RBAC markers are stale; run bash tools/go-checks.sh go-generate'
    diff "$work/permission-matrix.md" "$root/docs/architecture/permission-matrix.md" || die 'Generated permission matrix document is stale; run bash tools/go-checks.sh go-generate'
    export KUBEBUILDER_ASSETS="$work/controller-tools/envtest" KUBECONFIG=/dev/null USE_EXISTING_CLUSTER=false
    unset TEST_ASSET_KUBE_APISERVER TEST_ASSET_ETCD TEST_ASSET_KUBECTL KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT
    for tool in kube-apiserver kubectl etcd; do
        [[ -x $KUBEBUILDER_ASSETS/$tool ]] || die "Missing envtest executable: $tool"
    done
    go mod tidy -diff
    for formatter in "$(go env GOROOT)/bin/gofmt" "$cache/goimports"; do
        dirty=$("$formatter" -l .)
        [[ -z $dirty ]] || die "$formatter would change: $dirty"
    done
    go vet ./...
    go vet -tags=envtest ./...
    "$work/$lint/golangci-lint" run -c "$root/.golangci.yml" ./...
    go test -count=1 ./...
    go test -race -count=1 ./...
    "$KUBEBUILDER_ASSETS/kube-apiserver" --version >/dev/null || die 'kube-apiserver asset does not execute'
    "$KUBEBUILDER_ASSETS/etcd" --version >/dev/null || die 'etcd asset does not execute'
    go test -count=1 -tags=envtest ./...
    ;;
go-advisory)
    verify_tool "$scanner" "$scanner_version"
    curl -fsSL --retry 3 https://vuln.go.dev/vulndb.zip -o "$work/vulndb.zip"
    unzip -q "$work/vulndb.zip" -d "$work/db"
    modified=$(jq -er '.modified | strings | select(length > 0)' "$work/db/index/db.json")
    printf 'Go vulnerability database modified: %s\n' "$modified"
    printf 'Go vulnerability database SHA256: '
    shasum -a 256 "$work/vulndb.zip"
    "$cache/govulncheck" -db "file://$work/db" ./...
    ;;
*) die "Unknown Go target: $1" ;;
esac
