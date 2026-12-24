# ADR 0023: Ingest Theme Forge releases from their own tagged configuration

Status: **Accepted** on 2026-12-23, decided under the RS9 owner's delegated
authority. Implemented for intake only. Nothing here grants publication,
qualification or destination authority. Specification:
[tagged intake v1alpha1](../specs/rs9-tagged-intake-v1alpha1.md).

## Context

[ADR 0006](0006-live-publisher-gates-and-bootstrap-tenants.md) admitted four
exact Theme Forge releases through a bootstrap manifest, because those releases
had no `.rs9/` files of their own. It says that later releases must be ingested
from `.rs9/` captured from the authenticated tagged tree.

Five releases now carry those files: Odysseus 0.1.0, Solar Sail 0.4.0, Stellar
Loom 0.6.0, Stellar Burst 0.8.0 and Nebular Fusion 0.9.0. Five things stood in
the way:

1. **Configuration was named, not derived.** `require_configuration_authority`
   checked that an intent listed the digests of the tagged files. An edited
   intent with correct digests passed.
   [ADR 0022](0022-esa-target-and-source-tree-archive-profile.md) decision 5
   recorded this gap and fixed it for its own profile only.
2. **No product class fits Odysseus.** It is a library with no commands. Every
   existing class describes something that installs a command.
3. **npm tarballs could not be selected.** Tagged npm configurations declare
   `format = "npm-tarball"`. Release selection accepts only `tar.gz`, so none of
   the four npm tenants could be authenticated.
4. **The destination ID differed.** Tenants publish to `npm`; the example
   destinations file called it `npmjs`.
5. **Nothing pinned the new releases.**

## Decision

1. **The authority gate re-derives the intent.** Outside the bootstrap path,
   `require_configuration_authority` normalizes the authenticated tagged bytes
   again. It compares the result with the caller's intent and with the
   authenticated selection. Any difference is refused. The digest check stays,
   and runs first. The gate covers every caller, not only Theme Forge.

2. **Targets are bound only as far as the tag can vouch for them.** Adapter,
   package, name, destination ID and assets must match a tagged publication.
   Mode, status, platforms and URLs come from the operator's destinations file,
   so tagged bytes cannot confirm them.

3. **`js-library` is a product class with no distribution package.** It requires
   the Node runtime, the `npm-package-archive.v1alpha1` profile, and npm as the
   only adapter. It forbids commands, checks, launchers and a desktop entry. The
   authenticated package must have no `bin` or `directories.bin` entry. Asking for its distribution
   architectures is refused. Only `theme-forge-odysseus` maps to it.

4. **Odysseus and Burst use `npm-package-archive.v1alpha1`,** as Sail and Loom
   do. Nebular uses the profile its tag declares. No new profile is added.

5. **For the npm profiles, `npm-tarball` selects a `tar.gz` container.** The
   intent keeps the declared `npm-tarball`. Wheels and sdists stay refused, as
   does `npm-tarball` under any other profile.

6. **The npm registry destination ID is `npm`.** npm stays observe-only exactly
   as ADR 0006 requires.

7. **Admission is an exact pin.**
   `operators/theme-forge-tagged-202612/expectations.json` pins repository,
   release, tag object, commit, tree, and every selected asset. Pins choose a
   release and never vouch for its bytes. A new version needs a reviewed new pin.

8. **An unpublished Nebular wrapper is pending, not passed.** Nebular's profile
   compares its wrapper with npm. If npm's own record lacks that exact version,
   intake reports `pending`. Every other failure refuses.

9. **The bootstrap generation is unchanged.** It remains limited to its four
   exact releases and still refuses a tree that contains `.rs9/`.

## Alternatives rejected

- **Re-derive only in the new intake.** Other callers of the gate would keep the
  gap.
- **Rewrite the tagged configurations to say `tar.gz`.** The configuration
  schema requires `npm-tarball` for npm packages, and released tags do not move.
- **Treat Odysseus as `pure-js-cli` with no commands.** Distribution renderers
  would then accept a package that has nothing to install.
- **Reuse the ESA intake roster.** It is on an unmerged branch. This decision
  reuses that branch's configuration parsing unchanged, and the existing release
  expectation check.

## Consequences

- A caller with a hand-made intent is now refused, even when its digests are
  right. One existing test relied on this and was corrected.
- The configuration parser joins the import closure of the Nebular PyPI
  producer, because that producer imports the authority gate. Its closure digest
  therefore changes.
- When the source-tree archive profile lands, its own configuration check should
  use `rs9.tagged_configuration`, so that one rule exists once.
- Observing npm, qualifying packages and publishing to any channel remain
  separate work.

## What would make this wrong

1. An intent that differs from the tagged configuration in a tenant-owned field
   passes `require_configuration_authority`.
2. A mode, status, platform or URL in a target is treated as confirmed by the
   tag.
3. A `js-library` release that installs a command is authenticated, or gets a
   distribution package.
4. `pending` is reported for anything other than a version missing from npm, or
   is read as a pass.
5. Admission or an `authenticated` result is used as permission to publish.
6. A pinned tag or asset changes and intake still passes.

## Local links

- [Specification: Tagged intake v1alpha1](../specs/rs9-tagged-intake-v1alpha1.md)
- [Specification: Configuration v1alpha1](../specs/rs9-config-v1alpha1.md)
- [ADR 0002: GitHub Release as sole ingestion authority](0002-github-release-sole-ingestion-authority.md)
- [ADR 0006: LIVE1 gates and bootstrap](0006-live-publisher-gates-and-bootstrap-tenants.md)
- [ADR 0022: ESA target and source-tree archive profile](0022-esa-target-and-source-tree-archive-profile.md)
