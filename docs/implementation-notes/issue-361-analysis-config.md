# #361 — component mapping and layer rules for code-analysis

## What shipped

- `analysis/component-map.json` maps the 21 delivered diagram component IDs to
  the captured Python modules.
- `analysis/code-analysis.config.json` enables module grouping by
  `src/citadel` subpackage (`modules.depth: 3`) plus explicit Groups for the
  shared root files and the four workflow roles, and enables `boundaries` layer
  rules.
- `analysis/README.md` records the mapping rationale and the run command.

No runtime code or diagram changed.

## Receipt check

Run from the repository root with the delivered architecture JSON and a
temporary output directory:

```sh
node bin/archify.mjs code-analysis check . --language py \
  --ir candidate.json --map analysis/component-map.json \
  --config analysis/code-analysis.config.json --out /tmp/citadel-361
```

Observed receipt (2027-01-01):

- `diagram.ambiguousModules`: `[]`
- `diagram.unmappedModules`: `[]`
- `diagram.mappedComponents`: `13` of `21`; the 8 empty components are
  external services with no Python code (`keycloak`, `mlflow`, `omniroute`,
  `openfga`, `qdrant`, `temporal`, `web`, `writer`).
- `coverage.boundaries`: non-null: 12 layers matched, 14 rules configured.
- All 44 findings carry non-empty `componentIds` in the Atlas overlay data
  (`architecture/boundary` finding: `evalworker`).
- The layer check reported one real crossing with a source location:
  `src/citadel/workflows/eval_activities.py:20` — 6 imports of `evals` from
  `workflows`, which the configured rule forbids.
