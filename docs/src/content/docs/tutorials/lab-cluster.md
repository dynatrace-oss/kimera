---
title: Lab cluster
description: "Create and delete a disposable kind cluster for authorized Kimera evaluation."
audience: "New users who need a disposable local Kubernetes target"
prerequisites:
  - "Docker and kind installed"
  - "Kimera installed"
  - "Sufficient local resources for a three-node kind cluster"
risk: "Low; creates local cluster resources but no production access"
expected_result: "A kind cluster named kimera-test is available for read-only evaluation"
cleanup: "Run kind delete cluster --name kimera-test and remove the local kind configuration file after evaluation"
---

Kimera evaluates Kubernetes behavior, so this documentation uses a disposable local cluster as the first target. The source tree ships the same configuration at `src/kimera/config/kind/test-cluster.yaml`; the copy below makes the tutorial runnable from a published-package install.

## Write the kind configuration

```bash illustrative
cat > kimera-kind.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: kimera-test
nodes:
- role: control-plane
  kubeadmConfigPatches:
  - |
    kind: InitConfiguration
    nodeRegistration:
      kubeletExtraArgs:
        node-labels: "ingress-ready=true"
- role: worker
- role: worker
EOF
```

## Create the cluster

```bash illustrative
kind create cluster --config kimera-kind.yaml
```

kind adds a `kind-kimera-test` context to your kubeconfig and makes it current.

## Confirm the connection

Run a read-only assessment against a namespace to check that Kimera reaches the cluster:

```bash illustrative
kimera -n default assess
```

Deploy a workload into a namespace, then target that namespace with `-n` to assess it. The [first assessment](/kimera/tutorials/first-assessment/) walks through a full pass.

## Tear it down

```bash illustrative
kind delete cluster --name kimera-test
rm kimera-kind.yaml
```
