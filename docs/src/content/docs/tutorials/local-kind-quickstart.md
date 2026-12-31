---
title: Local kind quickstart
description: Create a throwaway kind cluster with the Kimera operator installed, apply a sample recipe, observe it and remove the cluster.
audience: Contributors and operators who want to run the Kimera operator on a local disposable cluster
prerequisites:
  - Docker, or colima with the repository under a shared path
  - Go 1.27.5 and a checkout of the Kimera repository
  - kubectl
  - Network access for the first provisioning
risk: Low; the harness creates a local three-node kind cluster and touches no other cluster
expected_result: A kind cluster named kimera-it-0a1b2c3d runs the operator, and a sample ValidationRecipe exists in it
cleanup: Run make test-kind-clean with the same CLUSTER value, then confirm no kimera-it cluster remains
---

This tutorial uses the kind harness in the repository. The harness pins its own `kind` binary and node image, builds the operator image, loads it into the cluster and installs everything the operator needs. The system `kind` binary is never used. The cluster has three nodes and needs about 2 GB of memory.

Run every command from the repository root.

## 1. Provision the pinned tools

```bash illustrative
make test-kind-provision KUBE_VERSION=1.35
```

The target builds `harnessctl` and downloads the pinned kind binary and node image (`makefile:46`). `KUBE_VERSION` accepts `1.30` or `1.35`.

## 2. Create the cluster and install the operator

The harness accepts only cluster names of the form `kimera-it-` followed by eight hex digits.

```bash illustrative
export KUBE_VERSION=1.35 CLUSTER=kimera-it-0a1b2c3d
make test-kind-create
```

`harnessctl create` builds the operator image from `controller/kindharness/image/Dockerfile.operator` and loads it into the nodes. It then creates the namespaces, the CRDs from `controller/config/crd/bases/`, the RBAC objects, the trust-bundle ConfigMap and the operator Deployment. A malformed manifest or a failed image load stops the command and removes the cluster.

## 3. Check the operator

The harness writes the kubeconfig to `tmp/kind-harness-runtime/<cluster>/kubeconfig`.

```bash illustrative
export KUBECONFIG="$PWD/tmp/kind-harness-runtime/$CLUSTER/kubeconfig"
kubectl -n kimera-system get deployment kimera-operator
kubectl get crd | grep kimera.dev
```

The Deployment reports one ready replica. The CRD list holds eleven `*.kimera.dev` entries.

## 4. Apply a sample

The samples in `controller/config/samples/` target the `unguard` namespace. The read-only recipe is cluster-scoped.

```bash illustrative
kubectl apply -f controller/config/samples/validationrecipe-v1.yaml
kubectl get validationrecipe assess-namespace-read-only -o yaml
```

The recipe `assess-namespace-read-only` declares `risk: read_only` and the trusted operation `assess_namespace`.

## 5. Observe the operator

```bash illustrative
kubectl -n kimera-system logs deployment/kimera-operator
kubectl -n kimera-system get events
```

The operator logs JSON to stderr. An exit logs `operator exited` with the error.

## 6. Run the full suite

The behavioral suite is optional and takes a long time. It checks the install and the admission boundaries.

```bash illustrative
make test-kind
```

`make test-kind-all KUBE_VERSION=1.35` runs create, test and clean in one supervised command. Use it instead of steps 2 and 6 when you want automatic cleanup.

## 7. Clean up

```bash illustrative
make test-kind-clean
make test-kind-sweep
```

`test-kind-clean` removes the cluster named by `CLUSTER`. `test-kind-sweep` removes every `kimera-it-*` cluster, including ones left by an interrupted run.

On a host with several kind clusters, kube-proxy can fail with `too many open files`. Raise `fs.inotify.max_user_instances` in the Docker VM.

## Next steps

- [Operator runbook](/kimera/how-to/operator-runbook/) covers a test cluster that is not kind.
- [Lab cluster](/kimera/tutorials/lab-cluster/) sets up the cluster for the Python tool.
