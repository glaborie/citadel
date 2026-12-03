# Citadel documentation

The [README](../README.md) says what Citadel is and what runs. This page is the
index of `docs/`: every page a reader is expected to open, and the question it
answers. Adding a page means adding a row here; a page that is not here is a
note, not documentation.

## Start here

| Page | Answers |
|---|---|
| [`../README.md`](../README.md) | What Citadel is, what runs today, and what has been proven |
| [`architecture.md`](architecture.md) | Which components exist, how a run flows through them, the threat model, the Compose topology |
| [`milestones.md`](milestones.md) | What each milestone promised, and the exit criteria it is judged by |
| [`repository-layout.md`](repository-layout.md) | Where a given file lives |
| [`exit-review-v0.1.md`](exit-review-v0.1.md), [`exit-review-v0.2.md`](exit-review-v0.2.md), [`exit-review-v0.3.md`](exit-review-v0.3.md), [`exit-review-v0.4.md`](exit-review-v0.4.md) | What each milestone actually proved, with the measurements behind it |

## Security

| Page | Answers |
|---|---|
| [`security/tool-tiers.md`](security/tool-tiers.md) | T0/T1/T2 classification, the approval flow, and the arguments a tool may not choose |
| [`security/citadel-threat-model.md`](security/citadel-threat-model.md) | Trust boundaries, assets, attacker capabilities, abuse paths and mitigations |
| [`security/llm-top10-mapping.md`](security/llm-top10-mapping.md) | Where each OWASP LLM Top 10 risk is covered |
| [`security/secrets.md`](security/secrets.md) | SOPS+age, secret custody, and the surfaces that must never see plaintext |
| [`security/static-analysis.md`](security/static-analysis.md) | The scanners, their gates, and how a finding is triaged |
| [`security/red-team-pack.md`](security/red-team-pack.md) | The cases, how to run them, and what a pass means |

## Operations

| Page | Answers |
|---|---|
| [`operations/start-a-run.md`](operations/start-a-run.md) | How to start a run and follow it to `run.end` |
| [`operations/cli.md`](operations/cli.md) | The `citadel` CLI surface for an operator |
| [`operations/host-firewall.md`](operations/host-firewall.md) | The host rules the stack expects |
| [`operations/policy-drift-check.md`](operations/policy-drift-check.md) | The drift gate, and what it proves |
| [`operations/policy-drift-runbook.md`](operations/policy-drift-runbook.md) | What to do when the gate reports drift |

## Architecture detail

| Page | Answers |
|---|---|
| [`architecture/metrics.md`](architecture/metrics.md) | The Prometheus metrics, and how the loopback UIs are reached |
| [`architecture/model-loop.md`](architecture/model-loop.md) | How a task becomes a model call, a tool call and an answer |
| [`architecture/tool-output-retention.md`](architecture/tool-output-retention.md) | What happens to stored tool output, and when it expires |
| [`observability-mlflow-assistant.md`](observability-mlflow-assistant.md) | The MLflow UI and gateway setup |

## Evaluation

| Page | Answers |
|---|---|
| [`evals/trajectory-schema.md`](evals/trajectory-schema.md) | The event schema every trace follows, and the graders that read it |
| [`evals/baseline.md`](evals/baseline.md) | The committed baseline table and how a run is compared to it |
| [`evals/judge-calibration.md`](evals/judge-calibration.md) | How the judge is calibrated against a human rater, and what agreement means |
| [`evals/calibration-sheet-v1.md`](evals/calibration-sheet-v1.md), [`evals/calibration-sheet-v2.md`](evals/calibration-sheet-v2.md), [`evals/calibration-sheet-v3.md`](evals/calibration-sheet-v3.md) | The blind-labelling rounds |
| [`evals/online-sampling.md`](evals/online-sampling.md) | Which live runs are sampled into the eval dataset |
| [`evals/red-team-report.md`](evals/red-team-report.md) | The generated red-team report |

## Decisions and evidence

| Page | Answers |
|---|---|
| [`adr/ADR-Index.md`](adr/ADR-Index.md) | The 30 ADRs, indexed; read the relevant one before changing a settled decision |
| [`implementation-notes/`](implementation-notes/) | The recorded drill behind each issue: what was run, and what it printed |
| [`standards/production-ready.md`](standards/production-ready.md) | The bar a change is held to |
