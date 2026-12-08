# Container exposure declarations

`kimera.container.assessment.exposure.evaluate_exposure(identity, api)` reads the
current configuration for a `WorkloadIdentity`. Supply a Kubernetes `CoreV1Api`
configured for `identity.cluster`. The reader does not load credentials or
verify that cluster binding.

The immutable `ExposureContext` has seven fields. Each serializes as `TRUE`,
`FALSE` or `UNKNOWN`.

| Field | Declaration |
| --- | --- |
| `host_network` | Pod `spec.hostNetwork` |
| `node_port_selected` | A `NodePort` Service selects the Pod |
| `load_balancer_selected` | A `LoadBalancer` Service selects the Pod |
| `privileged` | Container `securityContext.privileged` |
| `allow_privilege_escalation` | Container `securityContext.allowPrivilegeEscalation` |
| `run_as_non_root` | Container `securityContext.runAsNonRoot`, falling back to the Pod setting |
| `read_only_root_filesystem` | Container `securityContext.readOnlyRootFilesystem` |

An omitted boolean is `UNKNOWN` unless `run_as_non_root` inherits a declaration.
An explicit container `false` overrides Pod `true`. These fields do not establish
runtime enforcement or reconstruct settings at `identity.observed_at`.

## Reads and permissions

The reader checks the namespace and Pod name before any request. An invalid
Kubernetes name raises `ValueError`. It needs `get` on the named `pods` resource
and `list` on `services` in that namespace.

If the Pod read returns 401, 403 or 404, all fields are `UNKNOWN`. The same
applies unless the namespace, name and UID match and exactly one regular, init
or ephemeral container has the requested name. Neither case triggers a Service
list. A 401, 403 or 404 on the Service list leaves the Pod declarations intact
and both Service fields `UNKNOWN`. Other API errors propagate.

## Service selection

The reader lists Services once. Only a nonempty selector whose key-value pairs
all match the Pod labels counts. A `LoadBalancer` match does not imply a
`NodePort` match. Selection does not establish port routing or reachability.

`FALSE` requires a complete list with no match for that type. An empty `items`
array with list metadata and no partial-list marker counts as complete.
Missing metadata, a continuation token, remaining items or shard metadata
leave unobserved matches `UNKNOWN`. An observed match stays `TRUE`.

Missing Pod labels or an unspecified Service type leave only potential matches
unresolved. If the SDK returns no inventory, both Service fields are `UNKNOWN`.
If it rejects a malformed response, such as a Service list without the required
`items` array, its validation error propagates.
