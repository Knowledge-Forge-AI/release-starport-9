# RS9 documentation

Release Starport 9 is organized around stable, evidence-bound contracts across its ingestion, rendering, and publication control planes.

Theme Forge LIVE1 is pending / not live. See the [candidate disposition](live1-candidate.md),
[source inventory](live1-inventory.md) and [attended preparation runbook](../operators/live1/RUNBOOK.md).

- [CONT2 hosted candidate source](live1-hosted-candidate.md) — Source-defined lanes, custody and attended handoff.
- [CONT9 native-client source candidate](live1-native-client-cont9.md) — Lint/trust diagnostics, installed Nebular verification and pending run-8 handoff.
- [ADR 0007](adr/0007-hosted-candidate-lane-contract.md) — Hosted qualification authority.
- [Hosted artifact set v1alpha2](specs/rs9-hosted-artifact-set-v1alpha2.md) — Exact logical and archive custody.

## Architecture and governance

- [Architecture](architecture.md) — Control-plane responsibilities, publication modes, and trust boundaries.
- [Project contract](project-contract.md) — The declarative `.rs9/*.toml` tenant interface.
- [Adapter and destination boundary](architecture/adapter-destination-model.md) — Routing, destination observation, and repair contracts.
- [Migration map](architecture/migration-map.md) — Staged adoption surfaces, rollback strategies, and unresolved migration gates.
- [Theme Forge extraction inventory](architecture/theme-forge-extraction-inventory.md) — Observed facts extracted from first tenant.
- [Nebular shadow projection](architecture/nebular-shadow-projection.md) — Shadow package rendering for Nebular 0.6.1.
- [Install navigation](install/README.md) — Routes to current authorities.

## Architecture Decision Records (ADRs)

- [ADR 0001: Tenant contract v1alpha1](adr/0001-tenant-contract-v1alpha1.md) — Declarative project configuration under `.rs9/`.
- [ADR 0002: GitHub Release as sole ingestion authority](adr/0002-github-release-sole-ingestion-authority.md) — Rejection of speculative sources and ambient credentials.
- [ADR 0003: Authenticated ingestion and shadow adapters](adr/0003-authenticated-ingestion-and-shadow-adapters.md) — Bounded byte capture and deferred shadow adapters.
- [ADR 0004: Ingestion core and evidence profiles](adr/0004-ingestion-core-and-evidence-profiles.md) — Generic release capture, closed profiles, hardlink rejection, and in-process `ReleaseCapture`.
- [ADR 0005: Publication state, planner, and receipts](adr/0005-publication-state-planner-and-receipts.md) — Pure planner, observation derivation, evidence gates, revision allocation, receipts, and nine retry MUST rules.
- [ADR 0006: LIVE1 gates and bootstrap](adr/0006-live-publisher-gates-and-bootstrap-tenants.md) — Mandatory adapter gates, reviewed local verifier authority and exact-generation configuration.
- [ADR 0022 (Accepted 2026-12-14): ESA target and source-tree archive profile](adr/0022-esa-target-and-source-tree-archive-profile.md) — RS9 decision D2; admits ESA for intake only under a closed empty-role profile. D6 to D9 are decided.
- [ADR 0023 (Accepted 2026-12-23): Theme Forge tagged configuration](adr/0023-tagged-configuration-ingestion-for-theme-forge.md) — Re-derived tenant intent, the `js-library` class and pinned intake for five releases.

## Implemented specifications

- [Configuration v1alpha1](specs/rs9-config-v1alpha1.md) — Validator and normalizer contract, including the `[evidence]` schema amendment.
- [Release record v1alpha1](specs/rs9-release-record-v1alpha1.md) — Generic release selection, capture, and cryptographic identity.
- [Ingestion record v1alpha1](specs/rs9-ingestion-record-v1alpha1.md) — Authenticated input record for Nebular shadow profile.
- [Dependency evidence v1alpha1](specs/rs9-dependency-evidence-v1alpha1.md) — ELF dependencies, SONAMEs, interpreters, and package mapping.
- [Destination observation v1alpha1](specs/rs9-destination-observation-v1alpha1.md) — Derived destination states, subject binding, and readback verification.
- [Publication plan v1alpha1](specs/rs9-publication-plan-v1alpha1.md) — Pure planner actions, revision allocation, and semantic content identity.
- [Publication receipt v1alpha1](specs/rs9-publication-receipt-v1alpha1.md) — Execution attempt records and confirmed post-readback receipts.
- [Retry and idempotence v1alpha1](specs/rs9-retry-idempotence-v1alpha1.md) — Deterministic retry evaluation and the nine retry MUST rules.
- [LIVE1 policy and receipt v1alpha2](specs/rs9-live1-policy-receipt-v1alpha2.md) — Explicit migration and live-read authority.
- [Qualification record v1alpha1](specs/rs9-qualification-record-v1alpha1.md) — Executed local verifier boundary; imported verdicts grant no authority.
- [Bootstrap tenant v1alpha1](specs/rs9-bootstrap-tenant-v1alpha1.md) — Reviewed exception for these four releases only.
- [Tagged intake v1alpha1](specs/rs9-tagged-intake-v1alpha1.md) — Intake of pinned releases from their own `.rs9/` files; grants no publication authority.

## Accepted, unimplemented specifications

- [Source-tree archive v1alpha1](specs/rs9-source-tree-archive-v1alpha1.md) — Accepted contract (ADR 0022), not yet implemented or qualified: annotated tag, closed asset set, exact tagged-tree equality and fixed non-claims for ESA v0.1.0.

## Foundation qualification records

- [Foundation 1 disposition and qualification](foundation1-candidate.md) — Initial extraction and normalization qualification.
- [Foundation 2 candidate](foundation2-candidate.md) — Authenticated Nebular ingestion and shadow package adapters.
- [Foundation 2 qualification](foundation2-qualification.md) — Containerized build and install qualification receipts.
- [Foundation 2 inventory](foundation2-inventory.md) — File and test delta inventory.

Ecosystem-specific operator and adapter documentation will be added as individual publication channels are qualified and adopted.

- [CONT10 native-client repairs](live1-native-client-cont10.md) — Public APT modes, RPM lint custody, pacman trust classification and bounded preparation diagnostics.
- [CONT11 APT and RPM source candidate](live1-native-client-cont11.md) — Controlled invalid-envelope classification, RPM preservation policy and pending run-10 handoff.
- [CONT12 RPM record and custody repair](live1-native-client-cont12.md) — Portable scratch, typed evidence, exact Nebular predicates and attended run-11 diagnostic handoff.
- [CONT12R1 caller proof and custody](live1-native-client-cont12r1.md) — Independent client preparation, actual caller contracts, separate stage gates, and consumer evidence verification.
- [CONT13 RPM repository repair](live1-native-client-cont13.md) — Explicit writer ownership, deterministic noarch inputs, retained partial evidence and attended run-12 handoff.
- [CONT14 DNF contracts and noarch headers](live1-native-client-cont14.md) — Canonical state inventory, strict causal trust negatives, finished header readback and attended run-13 handoff.
- [CONT15 DNF diagnostics and gzip metadata](live1-native-client-cont15.md) — Ordered terminal failures, bounded same-command presentation, verified public metadata and attended run-14 handoff.
- [CONT16 evidence consumers and Pages transport](live1-native-client-cont16.md) — Source and binary custody roles, canonical publication adapters, bounded TLS diagnostics and attended run-15 handoff.
- [CONT17 Linux Nix runtime and origin readback](live1-native-client-cont17.md) — Candidate PRoot launch and signal diagnostics, required-lane retention and attended run-16 handoff.
- [CONT18 guest D-Bus and wheel diagnostics](live1-native-client-cont18.md) — Precise guest config closure, unresolved signal semantics, wheel failure evidence and attended run-17 handoff.
