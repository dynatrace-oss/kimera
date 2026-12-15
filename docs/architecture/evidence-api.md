# Evidence API

`ProviderBinding` and `EvidenceBundle` are namespaced, passive `evidence.kimera.dev/v1alpha1` projections. They store references and digests for externally signed evidence manifests. They do not store manifest content, verify signatures, fetch external data or reconcile external state.

## Types

| Type | Required spec fields | Purpose |
|---|---|---|
| `ProviderBinding` | `owner`, `provider`, `source`, `manifest` | Projects one external provider binding |
| `EvidenceBundle` | `owner`, `bindingRef`, `source`, `manifest` | Projects one evidence bundle associated with a provider binding |

`manifest.ref` is an opaque external reference. `manifest.digest` is the SHA-256 digest of the referenced manifest and must contain exactly 64 lowercase hexadecimal characters. `EvidenceBundle.spec.evidenceRefs` is optional and bounded to 64 opaque references of at most 512 characters each.

Both types expose `/status`. Status carries optional `observedGeneration`, `observedDigest`, `observedAt` and at most eight `metav1.Condition` entries.

## Identity and immutability

`owner` and `source` are immutable in both types. `ProviderBinding.spec.provider` and `EvidenceBundle.spec.bindingRef` are also immutable because they define the projection identity. `bindingRef` must use Kubernetes DNS subdomain name format. The API server enforces immutability with CEL transition rules. Mutable projection fields are the manifest reference, manifest digest and bundle evidence references.

## Validation behavior

The schemas are structural and bound string and list sizes. Malformed digests and oversize input are rejected as invalid. Unknown fields are rejected when a client uses `fieldValidation=Strict`.

Kubernetes removes unknown fields before admission for non-strict `POST`, `PUT` and patch operations. A resource-specific `ValidatingAdmissionPolicy` therefore must require `fieldValidation=Strict` for create and update operations on both resources and their `/status` subresources. Clients that cannot request Strict cannot write these resources under that policy.

Server-side apply is an exception in Kubernetes v1.35. An unknown field fails before admission with HTTP 500 rather than a uniform 4xx. The response names the field and stores nothing. This is upstream kubernetes/kubernetes#139253; no in-cluster admission configuration converts that failure to a 4xx in v1.35.

## Version scope

Only `v1alpha1` is served. These types do not establish a product minimum Kubernetes version, authentication model, provider adapter, evidence retention policy or reconciliation contract.
