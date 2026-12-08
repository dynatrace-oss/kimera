# Dynatrace entity resolution

`resolve_entity` maps a `WorkloadIdentity` to a Dynatrace entity using records supplied by the caller.
It does not query a tenant. `EntityObservation` describes normalized evidence, not a Dynatrace response format.

```python
from kimera.container.integrations.dynatrace.entity_resolver import (
    EntityObservation,
    resolve_entity,
)

result = resolve_entity(
    workload,
    environment=environment,
    observations=(EntityObservation.model_validate(row) for row in records),
)
```

The environment must match exactly. A record applies from `valid_from` up to but not including
`valid_until`, or indefinitely when the end is absent. The instant used for matching is
`workload.observed_at`. A later report may describe an earlier interval.

- `resolved`: one native reference remains. At least one of its records matches the cluster,
  namespace, workload kind, name and UID, pod UID and container name. A supplied pod name must agree.
- `ambiguous`: several native references remain, or none of the records for the sole candidate is
  complete. The resolver does not combine partial records to manufacture a match.
- `missing`: no compatible record remains. This says nothing about entities outside the supplied records.

Only `resolved` sets `result.selected`. Each candidate retains its native reference and the
observations that support it. Each observation must supply at least a cluster, namespace, workload UID
or pod UID. A display name alone cannot identify a candidate. Confidence does not break ties.

Two known, unequal image digests exclude a record. If either digest is unknown, the container can
still match, but `image_verified` is false for that record. A declared image tag or digest does not
substitute for the runtime digest.
