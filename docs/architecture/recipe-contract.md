# Read-only assessment recipes

`github.com/dynatrace-oss/kimera/controller/recipe` validates two in-memory JSON documents: a recipe and one concrete namespace assessment. It contacts no cluster or provider.

[`contract.schema.json`](../../controller/recipe/contract.schema.json) defines the required fields and allowed values for each document. A recipe names the eligible namespaces. Its preconditions describe what must already be true: the namespace exists, a workload is present, or both. Its expected signals state what an observer should report: an assessed namespace or an observed workload. Validation does not establish those facts.

Evidence requirements request an observation reference, a versioned evidence bundle reference, or both. Required capabilities name the kinds of provider evidence needed. A declaration does not establish coverage. The recipe permits only read-only risk, `assess_namespace` and no cleanup.

The [provider-free recipe](../../controller/recipe/testdata/provider-free.json) declares `"required_capabilities": []`. The deterministic check can supply its observation reference without a registered provider.

The plan selects one listed namespace. Its `request` has exactly the assessment policy's three fields: `operation`, `namespace` and `budget`. The budget requires one whole assessment and zero mutations. Unknown members, commands, query fields and provider query text fail validation.

## Digest bytes

1. Decode each document as one UTF-8 JSON object. Reject duplicate or unknown members, invalid Unicode, missing or null fields and trailing values. Budget numbers use the literal tokens `1` and `0`.
2. Validate both documents and the selector match. Every array contains distinct strings. Only `required_capabilities` may be empty. Sort each array by ascending ASCII byte value.
3. Serialize each full validated document separately as RFC 8785 canonical JSON. For these types that means sorted object keys, compact separators, literal ASCII strings, decimal integers and no final newline.
4. Compute SHA-256 over each serialization and encode it as 64 lowercase hexadecimal digits. The hashed `version` fields are `validation-recipe/v1` and `assessment-plan/v1`. Neither document contains a digest field.

The JSON Schema describes decoded values. A schema checker alone cannot detect duplicate keys discarded during parsing, distinguish `1` from `1.0`, or check membership across two documents.

## Go API

`recipe.Validate(recipeJSON, planJSON)` returns a `recipe.Digests` pair or an error with no digests. `recipe.Verify` takes both expected values from a record the caller has already authenticated:

```go
func checkPair(recipeJSON, planJSON []byte, expected recipe.Digests) error {
    return recipe.Verify(recipeJSON, planJSON, expected)
}
```

Changing either digest invalidates the match. The plan binds a namespace name, not its UID. Recreating the namespace under the same name leaves the digest unchanged. Receipt authentication, identity checks and authorization remain the caller's responsibility.

The [reference pairs](../../controller/recipe/testdata/vectors.json) cover one inventory recipe for two namespaces and a recipe requiring workload evidence for the original namespace. This command checks their independent digest values from the repository root with Go 1.27:

```sh
cd controller
GOPROXY=off go test ./recipe -run '^Test(KnownAnswerPairs|ProviderFreeAssessment)$' -v -count=1
```
