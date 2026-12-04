---
title: Lab cluster
description: This page covers lab clusters.
---

Kimera ships a [kind](https://kind.sigs.k8s.io/) configuration for a disposable test cluster at `src/kimera/config/kind/test-cluster.yaml`. It defines a cluster named `kimera-test` with one control-plane node and two workers.

## Create the cluster

```bash
kind create cluster --config src/kimera/config/kind/test-cluster.yaml
```

kind adds a `kind-kimera-test` context to your kubeconfig and makes it current.

## Confirm the connection

Run a read-only assessment against a namespace to check that Kimera reaches the cluster:

```bash
kimera -n default assess
```

Deploy a workload into a namespace, then target that namespace with `-n` to assess it. The [first assessment](/kimera/getting-started/first-assessment/) walks through a full pass.

## Tear it down

```bash
kind delete cluster --name kimera-test
```
