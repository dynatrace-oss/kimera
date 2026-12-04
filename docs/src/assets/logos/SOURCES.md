# Logo sources

Vendor logos inlined in `docs/src/assets/diagrams/overview.svg`. Each file here is the owner's artwork. All were retrieved on 2026-12-04.

Byte-level changes to the saved files: the four CNCF files gained a final newline so the `end-of-file-fixer` pre-commit hook leaves them unchanged. The copy inlined in the diagram moves each file's CSS class rules (`.cls-1{fill:…}`) onto the elements as presentation attributes, and it drops `id`, `data-name`, `role`, `<style>` and empty groups so that the logos do not collide in one document. Colours, paths and proportions are unchanged.

## Kubernetes

- File: `kubernetes-icon-color.svg` (diagram: Target cluster card)
- Owner: The Linux Foundation (Cloud Native Computing Foundation)
- Source: <https://raw.githubusercontent.com/cncf/artwork/64e9b173afa1ce482702ffa85d3f6cf60b49835a/projects/kubernetes/icon/color/kubernetes-icon-color.svg>
- Repository commit: `cncf/artwork@64e9b173afa1ce482702ffa85d3f6cf60b49835a` (2026-12-01)
- Upstream SHA-256: `ff5427cfeeff39e82834ab1b4fe3ed61fc08596225a17eed56adc04f7cc1f712`
- Terms: "All artwork in this repo is made available under the Linux Foundation trademark usage guidelines" (<https://github.com/cncf/artwork/blob/64e9b173afa1ce482702ffa85d3f6cf60b49835a/LICENSE.md>, <https://www.linuxfoundation.org/trademark-usage/>). The use "cannot imply that The Linux Foundation or its projects are sponsoring or endorsing the product."

## Kyverno

- File: `kyverno-icon-color.svg` (diagram: Defenses tested)
- Owner: The Linux Foundation (CNCF project Kyverno)
- Source: <https://raw.githubusercontent.com/cncf/artwork/64e9b173afa1ce482702ffa85d3f6cf60b49835a/projects/kyverno/icon/color/kyverno-icon-color.svg>
- Repository commit: `cncf/artwork@64e9b173afa1ce482702ffa85d3f6cf60b49835a`
- Upstream SHA-256: `41b8a114fe1856b62caeb600c665724d3caeade4ecd9350fb07c0d1e42ba2f92`
- Terms: as for Kubernetes (CNCF artwork `LICENSE.md`, Linux Foundation trademark usage guidelines)

## Open Policy Agent (shown for OPA Gatekeeper)

- File: `opa-icon-white.svg` (diagram: Defenses tested). The CNCF artwork repository has no separate Gatekeeper mark; Gatekeeper is an OPA project.
- Variant: white, chosen because the colour variant's `#566366` body has low contrast on the dark card
- Owner: The Linux Foundation (CNCF project Open Policy Agent)
- Source: <https://raw.githubusercontent.com/cncf/artwork/64e9b173afa1ce482702ffa85d3f6cf60b49835a/projects/open-policy-agent/icon/white/opa-icon-white.svg>
- Repository commit: `cncf/artwork@64e9b173afa1ce482702ffa85d3f6cf60b49835a`
- Upstream SHA-256: `9ba2470232ea79422147aa0ae18838aa03b73a209f04fc5d24eb6d15e1013d9a`
- Terms: as for Kubernetes

## Cilium

- File: `cilium_icon-color.svg` (diagram: Defenses tested)
- Owner: The Linux Foundation (CNCF project Cilium)
- Source: <https://raw.githubusercontent.com/cncf/artwork/64e9b173afa1ce482702ffa85d3f6cf60b49835a/projects/cilium/icon/color/cilium_icon-color.svg>
- Repository commit: `cncf/artwork@64e9b173afa1ce482702ffa85d3f6cf60b49835a`
- Upstream SHA-256: `b36a549db4a7b2a00a916b080cee8cee2f6ab59f76b91d8146ac9870e623cc67`
- Terms: as for Kubernetes

## Dynatrace

- File: `Dt_Logo_Color-Rev-Horizontal.svg` (diagram: enrichment). This is the owner's colour-reversed (dark background) horizontal logo, used as-is.
- Owner: Dynatrace LLC
- Source: Dynatrace media kit, <https://www.dynatrace.com/company/media-kit/>, link "Download logos" to the Brandfolder share <https://brandfolder.com/s/78wf38hgs9vcfj69qk7pnp3v> ("54 Assets from Dynatrace", created by Dynatrace 2026-04-13). File `Dt_Logo_Color-Rev-Horizontal.svg` from the share's zip download.
- Upstream SHA-256: `25576a74f1e9ec524bb1d8a65052ee654563b284e9bec859fb93cc3c7dcf1703` (saved file identical)
- Terms: Dynatrace Trademark Guidelines (2022-09), <https://assets.dynatrace.com/global/legal/dynatrace-trademark-usage-guidelines-2022-09.pdf>:
  - Item 9: use of Dynatrace logos "must be expressly authorized by Dynatrace and subject to the Dynatrace Logo Guidelines".
  - Item 5: use "must be limited to the exact form provided by or otherwise approved by Dynatrace".
  - Logo spacing: clear space around the logo equal to the height of the "e".
  - Item 11: every permissible use carries the attribution "[TRADEMARK] and any accompanying logos is/are either registered trademarks or trademarks of Dynatrace LLC or its subsidiaries in the United States or in other countries."
  - Questions: <brand@dynatrace.com>, <legalnotices@dynatrace.com>.
- Open item: express authorization for this use is not recorded here. Kimera is published by Dynatrace (`dynatrace-oss`), but its README states it is not officially supported by Dynatrace.

## Not vendor logos

Pod Security Admission, NetworkPolicy and RBAC use neutral stroke icons (shield, network, lock) drawn for the diagram, not the Kubernetes mark. The AI agent card and the output chips also use neutral stroke icons.
