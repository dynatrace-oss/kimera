# Controller release SBOM and provenance

Each `controller/vX.Y.Z` release publishes checksums, SBOMs, signatures and a build provenance attestation.
No command in this page was run against a published release, because none exists yet. Every command is unverified until the first release.

## What is published

| Asset | Produced by | Covers |
|---|---|---|
| `kimera-controller_<version>_linux_<arch>.tar.gz` | GoReleaser | Operator binary, amd64 and arm64 |
| `<archive>.spdx.json` | syft through GoReleaser | SPDX SBOM for each archive |
| `checksums.txt` | GoReleaser | SHA-256 of the archives |
| `checksums.txt.sigstore.json` | cosign keyless `sign-blob` | Signature bundle for `checksums.txt` |
| GitHub build provenance attestation | `actions/attest-build-provenance` | The archives and `checksums.txt` |
| Image signature on `ghcr.io/dynatrace-oss/kimera-controller:<version>` | cosign keyless `sign` | The multi-arch manifest |

`install.yaml` and `crd-schemas.tar.gz` are not covered by the checksums, signature or attestation.

## Verify

Set the version and download the assets.

```bash
VERSION=0.1.0
gh release download "controller/v$VERSION" --repo dynatrace-oss/kimera \
  --pattern 'checksums.txt*' --pattern '*.tar.gz' --pattern '*.spdx.json'
```

Check the archives against the checksums. On macOS use `shasum -a 256 -c` instead.

```bash
sha256sum --ignore-missing -c checksums.txt
```

Verify the checksums signature. The identity is the release workflow at the release tag.

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/dynatrace-oss/kimera/.github/workflows/release-controller.yml@refs/tags/controller/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Verify the provenance attestation of an archive and of `checksums.txt`.

```bash
gh attestation verify "kimera-controller_${VERSION}_linux_amd64.tar.gz" --repo dynatrace-oss/kimera
gh attestation verify checksums.txt --repo dynatrace-oss/kimera
```

Verify the image signature.

```bash
cosign verify "ghcr.io/dynatrace-oss/kimera-controller:$VERSION" \
  --certificate-identity "https://github.com/dynatrace-oss/kimera/.github/workflows/release-controller.yml@refs/tags/controller/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Read an SBOM with any SPDX tool, for example `jq '.packages[].name' <archive>.spdx.json`.

## Unverified

- Archive file names follow the GoReleaser default and may differ.
- The cosign certificate identity assumes the workflow ref is the pushed tag `controller/vX.Y.Z`.
- The `cosign verify-blob --bundle` and `cosign verify` flags are unchecked against cosign 3.x.
- `gh attestation verify` has not seen an attestation from this workflow.
