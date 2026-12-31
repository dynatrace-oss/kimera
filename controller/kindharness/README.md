# Kind integration harness

Prerequisites: Docker (colima works; the repository must be under a shared path), Go 1.27.5 and
network access for the first provisioning. The system `kind` binary is never used.

```bash
make test-kind-provision KUBE_VERSION=1.35   # pinned kind binary and node image
make test-kind-all KUBE_VERSION=1.35         # create, test, clean under a trap and reaper
make test-kind-create && make test-kind && make test-kind-clean   # decomposed; sweep-covered only
make test-kind-sweep                         # remove every kimera-it-* cluster
```

After a change to the controller write calls, regenerate the write inventory. Then measure the
settle wait again on both minors. A pin is valid only on the platform class that measured it.

```bash
tmp/kind-harness/bin/harnessctl inventory-writes -write
tmp/kind-harness/bin/harnessctl measure-settle --kube-version 1.35   # about 45 minutes
tmp/kind-harness/bin/harnessctl measure-settle --kube-version 1.30
tmp/kind-harness/bin/harnessctl select-settle-pin
tmp/kind-harness/bin/harnessctl verify-settle-pin    # offline; recomputes the pin
```

`select-settle-pin` writes the trial summaries to `config/evidence/` and names that file in
`pins.yaml`. Commit both. The raw journals and audit logs stay below `tmp/kind-harness-settle/`.

`make` builds `harnessctl` for linux/amd64, the CI platform. On macOS, build it for the host with
`go build ./cmd/harnessctl` in `controller/`, run it directly, and point `DOCKER_HOST` at the colima
socket.

The run-deletion canary checks the controller's Job-delete boundary without a token. The harness
admin client impersonates `system:serviceaccount:kimera-system:kimera-controller` with the group
`system:masters`. RBAC passes through the group, and the admission policies evaluate the controller
username. The controller itself holds no `batch/jobs` delete grant.

The API server rejects a TokenRequest shorter than 600 seconds on every supported minor.
`harnessctl` therefore mints every token with at least that lifetime.

The harness writes its own kubeconfig below `tmp/kind-harness-runtime/<cluster>/`. Only
`artifacts/` is uploaded by CI.

`harnessctl create` copies `controller/config/` into the runtime before install and uses only
that copy. Drill options can force the two independent install failures:

```bash
tmp/kind-harness/bin/harnessctl create --drill-malformed-manifest
tmp/kind-harness/bin/harnessctl create --drill-image-load-failure
```

Both drills must fail loudly and clean the throwaway cluster. They are never part of the scored
suite.

`KIMERA_KIND_DIAGNOSTIC=1` keeps a cluster whose install gates are not satisfied and records
each one in the install inventory; `TestInstallSurfaceExact` fails while any is recorded. Make
targets and CI never set it.

The cluster has three nodes and needs about 2 GB of memory. On hosts with several kind clusters, kube-proxy can fail
with `too many open files`; raise `fs.inotify.max_user_instances` in the Docker VM.
