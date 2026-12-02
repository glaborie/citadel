# ADR Index

Citadel records one ADR per architectural decision. Numbers are sequential; ADR-008 is the evolution roadmap referenced by other records.

| ADR | Title | Status |
|-----|-------|--------|
| [001](ADR-001.md) | Clean-slate Citadel repository and scope | Accepted |
| [002](ADR-002.md) | Temporal as the durable execution core | Accepted |
| [003](ADR-003.md) | Keycloak 26 for identity and delegated agent identity | Accepted |
| [004](ADR-004.md) | OpenFGA as the single authorisation store | Accepted |
| [005](ADR-005.md) | Multi-tenancy enforced from the first line of code | Accepted |
| [006](ADR-006.md) | OmniRoute constrained to provider routing | Accepted |
| [007](ADR-007.md) | Hosted inference with local DLP only | Accepted |
| [008](ADR-008.md) | Four-milestone evolution roadmap | Accepted |
| [009](ADR-009.md) | Bespoke HITL approval console | Accepted |
| [010](ADR-010.md) | Tool safety tiers and v0.1 allowlist | Accepted |
| [011](ADR-011.md) | Skills as documentation, never authority | Accepted |
| [012](ADR-012.md) | Hardened sidecar sandbox with gVisor upgrade path | Accepted |
| [013](ADR-013.md) | Fail-closed local DLP without a v0.1 reversible vault | Accepted |
| [014](ADR-014.md) | Durable idempotency with honest semantics | Accepted |
| [015](ADR-015.md) | Separate audit ledger from traces and Temporal history | Accepted |
| [016](ADR-016.md) | Permission-aware Qdrant retrieval with rerank and citations | Accepted |
| [017](ADR-017.md) | MLflow 3.x for trajectory evaluation | Accepted |
| [018](ADR-018.md) | Tenant-scoped cache and staged semantic routing | Accepted |
| [019](ADR-019.md) | Secrets and supply-chain hygiene | Accepted |
| [020](ADR-020.md) | Isolated untrusted web research pipeline | Accepted |
| [021](ADR-021.md) | MCP and A2A behind adapter seams | Accepted |
| [022](ADR-022.md) | Agent approvers for T1 calls | Accepted |
| [023](ADR-023.md) | CLI access from the sandbox, never from a worker | Accepted |
| [024](ADR-024.md) | Approvals travel as a single-use reference, not a token in history | Accepted |
| [025](ADR-025.md) | Hosted embedding may see DLP-redacted text; reranking stays in-stack | Accepted |
| [026](ADR-026.md) | One CLI for humans and agents | Accepted |
| [027](ADR-027.md) | Workers and tool services verify the run token and bind the payload to its claims | Accepted |
| [028](ADR-028.md) | Content taint travels with the tool call and refuses an agent approver | Accepted |
| [029](ADR-029.md) | The sandbox shares no network with a control-plane store | Accepted |
| [030](ADR-030-cache-partition-provenance.md) | Cache partitions key on resolved provenance | Accepted |
| [031](ADR-031-specialist-selection.md) | The API selects the specialist before it mints the run token | Accepted |
| [032](ADR-032-planned-runs.md) | Planned runs: one request, several specialists, one answer | Accepted |

## ADR-008 evolution roadmap

| Milestone | Theme | Key ADRs |
|---|---|---|
| v0.1 | Secure vertical slice | 001, 002, 003, 004, 005, 006, 007, 009, 010, 011, 012, 013, 014, 015, 019 |
| v0.2 | Knowledge and real credentials | 016, 017, 019, 020, 025 |
| v0.3 | Evaluation and cache | 017, 018, 031 |
| v0.4 | Protocols and routing | 018, 021 |

Keep this table reconciled with `docs/milestones.md` at every milestone exit review.

## Adding an ADR

1. Use the next sequential number; never skip a number.
2. Keep sections in order: Context → Decision → Consequences.
3. Reference concrete components, APIs and data flows in each decision item.
4. Include at least one Pro and one Con.
5. Add a row above and update the roadmap table if the decision affects milestone scope.
