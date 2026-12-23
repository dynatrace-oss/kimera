## Summary

<!-- State the user-visible change and its scope. -->

## Tests run

<!-- Name each command and its result. -->

- [ ] `uv run pytest`
- [ ] `uv run pre-commit run --all-files`
- [ ] Documentation change: `cd docs && npm run build`
- [ ] Technique or catalog change: `uv run python scripts/gen_technique_catalog.py --check`

## Release notes

- [ ] `CHANGELOG.md` has an `[Unreleased]` entry for every user-visible change
- [ ] Technique, recipe, API or metric-shape changes name the affected contract version or explain why none changed

## Authorization and safety

- [ ] Cluster-facing examples state authorization, risk and cleanup
- [ ] No planned operator, approval-service or runner-Job capability is presented as shipped
