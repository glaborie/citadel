# Code analysis config for Citadel

Two reviewed files align Archify's `code-analysis` view with the delivered
Citadel architecture diagram (issue #361):

- `component-map.json` maps each diagram component ID to captured module IDs.
- `code-analysis.config.json` sets module grouping (so each `src/citadel`
  subpackage is a module) and the configured layer rules.

Run against the delivered diagram and a chosen output directory:

```sh
node bin/archify.mjs code-analysis prepare <repo-root> \
  --language py --ir candidate.json \
  --map analysis/component-map.json \
  --config analysis/code-analysis.config.json \
  --out /tmp/citadel-analysis
```

## Mapping notes

The diagram models runtime services and a few finer code roles. External
services with no Python module of their own (`keycloak`, `mlflow`, `omniroute`,
`openfga`, `qdrant`, `temporal`, `web`, `writer`) map to `[]`.

Several code areas legitimately serve more than one diagram component, so the
config splits those modules by file instead of forcing an ambiguous one-module
mapping: `workflows` splits into orchestrator, specialists, model step and eval
worker modules; the root `src/citadel/*.py` shared files split into DLP, data,
and orchestrator-core modules. `scripts/` maps to `operator` and `fuzz/` to
`runner`.

The layer rules enforce: identity does not import workflows; policy does not
import tools; tools do not import workflows/api/ui/operator; and no runtime
layer imports `evals`. The current tree reports one existing `workflows` →
`evals` crossing in `src/citadel/workflows/eval_activities.py:20`, which is the
desired visibility rather than a silent pass.
