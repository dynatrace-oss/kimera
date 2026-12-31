---
title: Contribution guide
description: "Set up the development environment and run the Python, documentation, catalog and changelog gates before a pull request."
audience: "Contributors changing Kimera code, techniques or documentation"
prerequisites:
  - "Python 3.11 or later, uv and Node 22.23.4 or later"
  - "A fork or clone of the repository"
risk: "Low; development commands are local unless a test or documentation procedure explicitly targets a cluster"
expected_result: "Local quality gates run in the same form CI runs them"
cleanup: "Remove the checkout or virtual environment when no longer needed"
---

Contributions run through `uv` for Python and `npm` for the docs site. Read `CONTRIBUTING.md` in the repository root for the pull-request process; this page covers the local gates.

## Development setup

```bash illustrative
git clone https://github.com/dynatrace-oss/kimera
cd kimera
uv sync --all-extras
```

## Gates

Run these before opening a pull request. `pre-commit` covers whitespace and YAML checks, Ruff and mypy; CI additionally runs pytest across supported Python versions, runs the Dynatrace contract test without network access and audits dependencies:

```bash illustrative
uv run pytest                          # test suite with coverage
uv run ruff format . && uv run ruff check .   # format and lint
uv run mypy .                          # strict type check
uv run pre-commit run --all-files      # whitespace, YAML, Ruff and mypy hooks
```

## Technique catalog

The technique catalog page is generated from the registry, so edit the YAML rather than the Markdown. After changing a technique, regenerate the catalog:

```bash illustrative
uv run python scripts/gen_technique_catalog.py
```

The test suite runs the generator with `--check` and fails on drift, which keeps the catalog, the phase counts and the tool and command coverage honest. See [write a technique](/kimera/how-to/write-a-technique/).

## Docs site

The site is an Astro Starlight project under `docs/` with its own Node package. Node 22.23.4 or later is required. Run it locally with:

```bash illustrative
cd docs
npm ci
npm run dev
```

`npm run build` produces the static site that CI deploys to GitHub Pages.

## Documentation checks

Three `make` targets cover the docs site:

| Target | What it does |
|---|---|
| `make docs` | Installs the docs dependencies with `npm ci` and builds the static site. |
| `make docs-check` | Runs `make docs`, then `docs/scripts/docs-check.mjs`. The script checks internal links and anchors in the built site and code fence markers in the source. |
| `make docs-clean` | Removes `docs/dist` and `docs/.astro`. |

Every code fence carries a marker after its language. Use `executed` when the block ran and its output is real. Use `illustrative` for a sample that did not run. `docs-check` fails on a fence without a marker.

## Changelog

Every user-visible change gets an entry under `[Unreleased]` in `CHANGELOG.md`, in the same commit that makes the change. The file follows the [Keep a Changelog](https://keepachangelog.com/) format, grouped Added, Changed, Fixed, Removed and Security. `RELEASING.md` describes how a release moves the `[Unreleased]` entries into a version section.
