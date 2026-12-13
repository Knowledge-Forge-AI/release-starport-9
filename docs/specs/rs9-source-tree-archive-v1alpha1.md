# Source-tree archive evidence profile v1alpha1

Status: **Proposed**, for RS9 decision D2. It is not implemented, not
qualified, and not accepted by `rs9.contract validate`. It grants no ingestion,
publication, qualification or confirmation authority. See
[ADR 0022](../adr/0022-esa-target-and-source-tree-archive-profile.md).

Profile identifier: `source-tree-archive.v1alpha1`. First and only target in
scope: ESA v0.1.0.

## Purpose

This profile authenticates a GitHub Release whose single payload is a
gzip-compressed tar that RS9 can prove is an exact export of the tagged Git
tree. It adds the following to the generic release core
([release record v1alpha1](rs9-release-record-v1alpha1.md)), and changes no
generic rule:

- an annotated-tag requirement;
- a closed release asset set;
- canonical checksum bytes;
- stricter raw-header rules;
- member-for-member tree, blob and mode equality with the tagged commit;
- a small set of layout and content checks;
- fixed non-claims in its result.

## Evidence roles

**The role set is empty: `PROFILE_ROLES["source-tree-archive.v1alpha1"] = set()`.**

ESA's two-asset shape suffices, and ESA adds no evidence assets:

| Release asset | Profile meaning |
|---|---|
| `esa-v{version}.tar.gz` | The single payload asset: `format = "tar.gz"`, `platforms = ["any"]`, `checksum_covered = true`. |
| `SHA256SUMS` | The `[evidence].checksums` file. It is not a role and is not covered by itself. |

Roles considered and rejected:

- **`provenance` (tenant-uploaded).** It would be an unsigned producer
  assertion with no trust root RS9 accepts. Tree equality below proves the
  property it would assert.
- **`notice`, `third-party-notices` or `sbom-spdx`.** These would duplicate
  the tagged legal files, which are inside the archive and bound to tagged
  blobs. ESA declares no runtime dependencies, so an SBOM would state nothing
  RS9 can check.

If a later version adds a role, ESA must publish that asset in every release
the version governs. Role sets are exact.

## Native checks

Every check fails closed with a stable `SOURCE_TREE_*` code, or with the
generic code named. Checks 1 to 3 run during or immediately after
`authenticate_release`. Checks 4 to 7 run in `evaluate_profile` against the
sealed capture.

### 1. Release and annotated-tag chain

The generic core already requires:

- a non-draft release;
- the explicit prerelease policy;
- repository full name and positive numeric ID;
- release tag equal to the selected tag, and ref equal to `refs/tags/<tag>`;
- a tag chain peeling to a commit;
- `target_commitish` either equal to that commit or not a SHA;
- commit-to-tree agreement and a non-truncated recursive tree.

The profile adds:

- **The tag is annotated with exactly one tag object.** `tag.tag_objects` has
  length 1. A lightweight tag (length 0) or a nested tag (length ≥ 2) is
  refused with `SOURCE_TREE_TAG`.
- **The tag object names the tag and points at the commit.** Its `tag` field
  equals the selected tag, and its `object.type` is `commit`.
- **The tag object's signature and tagger are recorded, never verified.** The
  result carries `tag_signature_verified: false` whatever GitHub's
  `verification` field says.
- **Prerelease follows `[release].prerelease`.** ESA's v0.1.0 uses `reject`.
  See D8 for rehearsals.

**Core change required (additive):** `authenticate_release` must seal
`api/ref.json` and `api/tags.json` the way it already seals `api/tree.json`
and `api/release.json`. That means recording a hash at authentication and
exposing an accessor that checks it. The profile must read tag objects only
through that accessor.

### 2. Asset selection, hashing and checksum bytes

The generic core already requires, for each selected asset:

- exactly one uploaded asset of that name;
- a positive asset ID;
- a size match;
- a match with GitHub's `sha256:` digest;
- `SHA256SUMS` agreement for covered assets.

Unselected assets are never fetched.

The profile adds:

- **The release asset set is closed.** Using the sealed release metadata, the
  release's complete asset list must be exactly {payload, `SHA256SUMS`}, with
  `state = "uploaded"` for both. Any third asset is refused
  (`SOURCE_TREE_ASSET_SET`), because ESA's contract says "exactly two assets"
  and an extra asset would be unauthenticated content beside the payload.
  GitHub's generated source downloads are not release assets and are ignored.
- **The `SHA256SUMS` bytes are canonical.** The bytes must equal exactly
  `<64 lowercase hex>` + two spaces + `<payload name>` + LF. That means:
  - one line;
  - a bare filename, with no `./` prefix;
  - no `*` binary marker;
  - no CR;
  - no BOM;
  - no self-entry.

  Any deviation is refused (`SOURCE_TREE_CHECKSUMS`). This is stricter than
  the generic grammar, which accepts several lines and ignores rows for
  unselected names.
- **Byte preservation inside RS9.** RS9 holds the captured bytes read-only in
  its confined capture directory and never rebuilds, recompresses or repacks
  them. Whether RS9 *outputs* preserve them is decision D9.

### 3. Raw tar-header inspection

**RS9 never extracts the archive to a filesystem.** It streams the archive,
inspects each header before reading the member's data, and visits regular-file
bytes only after the whole structure has passed. This is the existing
two-pass design of `rs9.archives.inspect_archive`.

The generic inspector already refuses:

- an unsafe or non-NFC path;
- an absolute path or `..`;
- a second root;
- a duplicate path;
- setuid or setgid bits;
- hard links;
- special members;
- truncated members;
- violations of the member, size and compression-ratio limits.

The profile adds:

- **One gzip member, no gzip-level metadata to interpret.** The stream is a
  single gzip member with no bytes after it. Header name and mtime are
  recorded, not required; `gzip -n` writes neither.
- **Nothing after the tar end-of-archive marker except zero bytes.**
  Otherwise `SOURCE_TREE_TRAILING`.
- **At most one global pax header, and it binds the commit.** Its only key
  must be `comment`, whose value equals the tagged commit SHA. `git archive`
  writes exactly this when given a commit or tag. Absence, any other key, or
  per-member pax keys other than `path`/`linkpath` length extensions are
  refused (`SOURCE_TREE_PAX`).
- **Allowed member types:** regular files (`0`) and directories (`5`) only.
  Symlinks are refused (`SOURCE_TREE_MEMBER_TYPE`), even though the generic
  core accepts in-root symlinks.
- **Exact modes:** directories `0755`, regular files exactly `0644` or `0755`
  (`SOURCE_TREE_MODE`).
- **The root is `<project.id>-<version>`.** For ESA that is `esa-0.1.0`. The
  first member must be the root directory entry. Every other member lies
  beneath it (`SOURCE_TREE_ROOT`).
- **No path component equal to `.git`** (`SOURCE_TREE_PROHIBITED`). Other
  exclusions, such as `.serena/` and `.claude/`, are enforced only indirectly:
  check 4 refuses anything not in the tagged tree. Keeping such directories
  out of the tagged tree is ESA's responsibility. v1alpha1 has no
  tenant-configurable prohibited-path list.
- **Owner, group and mtime are recorded, never required.** `git archive`
  writes uid and gid 0 and the commit time.

### 4. Exact tree, blob and mode equality with the tagged commit

The profile uses the sealed tree from `rs9.release_core.authenticated_tree`.
Let *T* be the recursive tree entries and *A* the archive members with the
root prefix and its `/` removed (the root entry itself excluded). Then:

- **Each tree entry type has one archive form:**

  | Tree entry | Required archive member |
  |---|---|
  | `blob` with mode `100644` | regular file, mode `0644` |
  | `blob` with mode `100755` | regular file, mode `0755` |
  | `tree` (`040000`) | directory, mode `0755` |
  | `120000` (symlink) or `160000` (gitlink or submodule) | none: refused (`SOURCE_TREE_ENTRY_TYPE`) |

- **The path sets are equal:** every *T* path is in *A*, and every *A* path is
  in *T* (`SOURCE_TREE_SET`).
- **Every regular file's blob ID matches.** For each regular file, the SHA-1
  of `blob <size>\0<bytes>`, computed from the archive bytes in the visitor
  pass, equals the tree entry's `sha` (`SOURCE_TREE_BLOB`).
- **The result binds both sides.** It records the canonical tree hash, the
  archive manifest hash, the member count and the executable path set.

Consequences of this rule:

- An archive made with Git's default `tar.umask` (`0002`, giving `0664` and
  `0775`) fails.
- An archive affected by `export-ignore`, `export-subst`, `text`/`eol`
  conversion or `filter` attributes fails.
- An archive made from any commit other than the tagged one fails.

### 5. Layout, `VERSION`, notes and legal files

- **The executable set is the declared command set.** The set of tree paths
  with mode `100755` must equal the set of the payload asset's `commands`
  paths, with the root prefix removed. ESA's set is `bin/esa`,
  `bin/esa-askpass` and `bin/esa-seal-cred`. Every declared command is
  therefore `0755`, and nothing else is executable (`SOURCE_TREE_EXECUTABLES`).
  `launchers` are refused under this profile.
- **`VERSION` exists as a `100644` blob and its bytes equal exactly
  `<version>\n`** (`SOURCE_TREE_VERSION`).
- **The release notes file is `docs/releases/<tag>.md`** (for ESA,
  `docs/releases/v0.1.0.md`). It must be a `100644` blob, non-empty, UTF-8 and
  NFC (`SOURCE_TREE_NOTES`). **RS9 does not judge whether the notes are
  "finalized".** It records their blob ID and SHA-256 and emits
  `release_notes_finality_asserted: false`. Finality, such as the absence of
  draft markers, is ESA's pre-publication check.
- **`.rs9/project.toml` and `.rs9/releases.toml` exist as `100644` blobs.** No
  other entry exists under `.rs9/`, matching the configuration spec's closed
  file set (`SOURCE_TREE_CONFIGURATION`).
- **Every `license.files` entry exists as a `100644` blob.** The license
  expression passes the existing SPDX syntax check. RS9 makes no
  legal-sufficiency, reconciliation or compatibility determination.

### 6. Configuration authority and selection mapping

The intent is normalized **only** from the `.rs9/` bytes captured at the tagged
commit and bound to its blobs (`include_configuration=True`, together with
`rs9.bootstrap.require_configuration_authority`). If the caller supplies a
`.rs9/` that differs, the operation is refused.

`selection_for_intent` needs a profile branch. Its `source_paths` are exactly:

`license.files` ∪ {`.rs9/project.toml`, `.rs9/releases.toml`, `VERSION`, `docs/releases/<tag>.md`}

That set excludes `package.json`. Today every non-Tauri profile adds
`package.json`, which ESA does not have, so capture would fail. Payload rows
use `command_policy = "native-executable"`, which ESA's mode `0755` entry
points satisfy.

For ESA v0.1.0 the compiled selection is:

```json
{
  "schema": "rs9.release-selection.v1alpha1",
  "repository": "Knowledge-Forge-AI/ephemeral-snowflake-artificer",
  "tag": "v0.1.0",
  "prerelease": "reject",
  "checksums": "SHA256SUMS",
  "payload_assets": [{
    "id": "source", "name": "esa-v0.1.0.tar.gz", "format": "tar.gz",
    "platforms": ["any"], "command_policy": "native-executable",
    "commands": {"esa": "esa-0.1.0/bin/esa",
                 "esa-askpass": "esa-0.1.0/bin/esa-askpass",
                 "esa-seal-cred": "esa-0.1.0/bin/esa-seal-cred"}
  }],
  "evidence_assets": [],
  "source_paths": [".rs9/project.toml", ".rs9/releases.toml", "COMMERCIAL-LICENSE.md",
                   "LICENSE", "NOTICE", "VERSION", "docs/releases/v0.1.0.md"],
  "limits": {"asset_bytes": 67108864}
}
```

The `limits` narrowing is a recommendation; the maintainer picks the value.

**Normalization gap.** `rs9.contract normalize` requires a non-empty
destinations file, even though ESA declares no adapters and resolves to no
targets. An adapter-less intake must not invent a destination to satisfy this.
The implementation needs an intake normalization path that takes no
destinations. That path is part of this profile's implementation, not an ESA
change.

### 7. Non-claim preservation

The profile result (`rs9.evidence-profile-result.v1alpha1`, profile-owned
`sections`) always contains these fixed fields:

```json
"non_claims": {
  "native_qualified": false,
  "runtime_executed": false,
  "tenant_qualification_imported": false,
  "tag_signature_verified": false,
  "provenance_verified": false,
  "release_notes_finality_asserted": false,
  "legal_resolution": false,
  "publication_authorized": false,
  "confirmation_issued": false
}
```

The result has no field that could carry a stronger claim. ESA's own
non-claims, such as that it is not natively qualified, are neither ingested
nor contradicted. RS9 never executes ESA code under this profile, and no
`[[checks]]` run.

The result satisfies no adapter gate. In particular, it is not
`release.authenticated` for any publisher until a destination exists and D7
names a confirming role.

## Exact `.rs9/` content for ESA v0.1.0

These two files are the whole `.rs9/` directory. RS9's offline validator
accepted them in a scratch run, with the profile identifier temporarily added
to `PROFILE_ROLES` with an empty role set. Without that registration
`validate` refuses them with `INVALID_CONFIG`, as the
`[evidence].profile` choice check requires.

`.rs9/project.toml`:

```toml
schema = "rs9.project.v1alpha1"

[project]
id = "esa"
name = "Ephemeral Snowflake Artificer"
repository = "Knowledge-Forge-AI/ephemeral-snowflake-artificer"
summary = "Build ephemeral virtual-machine images from declarative recipes"

[license]
expression = "AGPL-3.0-or-later"
source = "tagged-repository"
files = ["LICENSE", "NOTICE", "COMMERCIAL-LICENSE.md"]

[runtime]
kind = "python"
constraint = ">=3.9"

[[commands]]
name = "esa"
interface = "cli"

[[commands]]
name = "esa-askpass"
interface = "cli"

[[commands]]
name = "esa-seal-cred"
interface = "cli"
```

`.rs9/releases.toml`:

```toml
schema = "rs9.releases.v1alpha1"

[release]
tag = "v{version}"
prerelease = "reject"

[[assets]]
id = "source"
name = "esa-v{version}.tar.gz"
format = "tar.gz"
platforms = ["any"]
commands = { esa = "esa-0.1.0/bin/esa", esa-askpass = "esa-0.1.0/bin/esa-askpass", esa-seal-cred = "esa-0.1.0/bin/esa-seal-cred" }

[evidence]
profile = "source-tree-archive.v1alpha1"
checksums = "SHA256SUMS"
assets = []
```

Notes for ESA:

- **The repository, `summary` and license expression must be confirmed.**
  They are taken from ESA's checkout (`LICENSE`, `NOTICE`, the README's
  license section). ESA must confirm them, especially that the release
  repository is the non-`_dev` one.
- **Command paths repeat the version.** Command paths are not `{version}`
  templates in `rs9.releases.v1alpha1`, so each release must edit them along
  with `VERSION`. Templated command paths would be a configuration-schema
  amendment, deferred.
- **Every executable is a declared command, so all three entry points are
  listed.** If `esa-askpass` and `esa-seal-cred` are helpers that should not
  be exposed on `PATH`, a successor profile needs a separate "internal
  executable" field. v1alpha1 records them as commands, and the record alone
  exposes nothing.
- **No `[[checks]]` are declared.** RS9 does not execute them under this
  profile. ESA may add them for future adapters.
- **No adapter files** (`nix.toml`, `homebrew.toml` and so on) are present.
  Their absence means no publication target.

## What ESA must do before tagging

1. **Commit the two `.rs9/` files above**, after confirming the notes above.
2. **Commit `VERSION`** containing exactly `0.1.0\n`.
3. **Commit the release notes at `docs/releases/v0.1.0.md`.**
4. **Make Git's own modes match ESA's contract.** The Git modes must be
   `100755` on exactly the three `bin/` files and `100644` on everything else.
   Avoid:
   - symlinks;
   - submodules;
   - `export-ignore`, `export-subst`, `text`/`eol` and `filter` attributes;
   - any tracked `.git`-named path.
5. **Create the annotated tag `v0.1.0` directly on the release commit.** Do not
   nest it.
6. **Build the archive from the tag:**
   `git -c tar.umask=0022 archive --format=tar --prefix=esa-0.1.0/ v0.1.0 | gzip -n -9 > esa-v0.1.0.tar.gz`
7. **Write `SHA256SUMS`** as exactly one line: the lowercase hex digest, two
   spaces, `esa-v0.1.0.tar.gz`, then LF.
8. **Publish a non-draft, non-prerelease GitHub Release** on `v0.1.0` with
   exactly those two assets, with `target_commitish` the tagged commit or a
   branch name.
9. **Do not tag until the maintainer has accepted this profile and it is
   qualified.** Also settle D6 and D7 first, as ESA has stated.

ESA needs **no** extra evidence assets: no provenance file, no detached notice
and no SBOM.

## Target roster entry

The current `origin/main` has no intake roster file. The only one,
`operators/intake/targets.json` (schema `rs9.operational-targets.v1alpha1`),
exists on a stale local `main` that is not an ancestor of the current tip. That
roster's schema also has APGR-specific keys. The maintainer must therefore
choose the location. Recommended content:

```json
"esa": {
  "repository": "Knowledge-Forge-AI/ephemeral-snowflake-artificer",
  "tag": "v0.1.0",
  "evidence_profile": "source-tree-archive.v1alpha1",
  "prerelease": "reject",
  "release_id": null,
  "commit": null,
  "tag_object": null,
  "archive_sha256": null
}
```

- **The `null` pins** are filled only from a reviewed first authentication of
  the published release. They are never filled from ESA's say-so.
- **After pinning, a changed value refuses later intakes.** This covers a moved
  tag, a replaced tag object or a re-uploaded asset.
- **Admission to the roster grants intake only.**

## Qualification before the profile is usable

1. **Specification review.** An independent architecture review of this spec
   and ADR 0022, then RS9 maintainer acceptance.
2. **Implementation by the implementer role, not Claude:**
   - role registration;
   - configuration-spec and ADR 0004 amendments: the closed profile list and
     empty role sets;
   - the sealed `ref`/`tags` accessors;
   - the selection branch;
   - the destination-free intake normalization;
   - the profile evaluator.
3. **Hermetic tests from synthetic Git repositories built at test time** (no
   network). Every row in this table must refuse with its stated code:

   | Case | Expected |
   |---|---|
   | Canonical archive, `tar.umask=0022` | pass |
   | Default umask (`0664`/`0775`) | `SOURCE_TREE_MODE` |
   | Lightweight tag; nested annotated tag | `SOURCE_TREE_TAG` |
   | Third release asset | `SOURCE_TREE_ASSET_SET` |
   | `SHA256SUMS` with `*`, `./`, CRLF, a second line, uppercase hex, or no final LF | `SOURCE_TREE_CHECKSUMS` (or the generic `CHECKSUM_FORMAT`) |
   | Archive from a different commit; edited member; added or missing member | `SOURCE_TREE_PAX` / `SOURCE_TREE_BLOB` / `SOURCE_TREE_SET` |
   | `export-subst` or `export-ignore` in the tree | `SOURCE_TREE_BLOB` / `SOURCE_TREE_SET` |
   | Symlink or submodule in the tree | `SOURCE_TREE_ENTRY_TYPE` / `SOURCE_TREE_MEMBER_TYPE` |
   | Extra executable; command not executable | `SOURCE_TREE_EXECUTABLES` |
   | `VERSION` mismatch or missing; notes missing | `SOURCE_TREE_VERSION` / `SOURCE_TREE_NOTES` |
   | Trailing non-zero data after the tar end-of-archive marker; second gzip member | `SOURCE_TREE_TRAILING` |
   | Caller `.rs9/` differs from tagged `.rs9/` | configuration-authority refusal |

4. **Offline captured-fixture authentication.** A recorded capture directory
   (`api/*.json` and `assets/`) for a synthetic release passes
   `authenticate_release` and `evaluate_profile`. Mutating each sealed file is
   detected.
5. **Live read-only rehearsal** against a real ESA release: the prerelease
   rehearsal (D8) if it is chosen, otherwise the real v0.1.0 only after it is
   published.
6. **Approval of the exact resulting record and profile-result hashes** by the
   role D7 names, under the attended-approval rule of the
   [qualification record](rs9-qualification-record-v1alpha1.md).

The profile is "usable" for ESA only after steps 1 to 6. Before that, any
RS9 output about ESA is information, not authentication.

## Open RS9 decisions this does not settle

D3 is moot under B0, because there is no detached hand-off file. D4 is settled
by ESA withdrawing its request that RS9 give authority to ESA qualification
receipts. Neither is reopened here.

### D6: publishing the `(archive_sha256, commit)` and `(tag, tag_object, commit)` mapping

- **Option (a): RS9 publishes nothing.** The tag and `SHA256SUMS` on ESA's own
  release already carry the mapping. RS9 returns its audit record to the ESA
  maintainer out of band. Cheapest option, but nothing RS9-authored is
  externally verifiable.
- **Option (b): RS9 publishes a canonical mapping document on an RS9-owned
  origin.** The document is the public subset of the release record:
  - repository ID;
  - release ID;
  - tag;
  - tag object SHA;
  - commit;
  - tree;
  - asset names, sizes and SHA-256 values;
  - profile-result hash.

  It is published only after D7 approval. It is externally verifiable against
  GitHub, but it needs an owned origin and a retention policy.
- **Option (c): option (b) plus an RS9 signature.** This needs a signing key
  and a rotation policy that RS9 has not designed.
- **Recommendation: option (b).** The document should state that it is a
  canonical hash binding, not a signature. Until an origin is chosen, fall
  back to option (a) and tell ESA that R5 stays blocked.

### D7: the role that confirms intake

- **Option (a): the RS9 maintainer, as attended approver.** The maintainer
  approves the exact record and profile-result hashes, consistent with the
  qualification-record rule requiring "an independent attended approver".
- **Option (b): a named agent reviewer role.** Rejected by current RS9
  practice: agent outputs are information, and imported verdicts grant
  nothing.
- **Option (c): no confirming role.** ESA treats every RS9 output as
  information. This leaves ESA's own gate unsatisfiable.
- **Recommendation: option (a).** The approval should be recorded as a reviewed
  RS9 commit by the maintainer that names both hashes. This needs no new
  signing infrastructure.

### D8: offline dry-run and prerelease rehearsal

- **Option (a): an offline checker** with this signature:

  `rs9 source-tree-archive check PROJECT --archive FILE --checksums FILE --git-dir DIR --tag TAG`

  It runs checks 2 to 7 against a local Git repository (`git ls-tree -r`, the
  tag object) and makes no network calls. Its output is labelled
  non-authoritative. It lets ESA catch mode, attribute and checksum mistakes
  before burning the tag.
- **Option (b): a public prerelease rehearsal.** ESA publishes a public
  prerelease such as `v0.1.0-rc.1` with `prerelease = "allow"` in that tag's
  `.rs9/releases.toml`, its own `VERSION`, notes, root `esa-0.1.0-rc.1/` and
  asset name. It is end-to-end but public, and it needs a second release
  commit.
- **Option (c): both.**
- **Recommendation: option (c), with option (a) mandatory.** Ship the offline
  checker as part of this profile's implementation. Treat the rehearsal as
  ESA's choice, because it publishes a visible prerelease on ESA's repository.

### D9: byte preservation in RS9 outputs

- **Option (a): every ESA output preserves the exact uploaded bytes.** This
  allows only pass-through channels, such as a Homebrew URL or Nix `fetchurl`
  pointing at the GitHub asset.
- **Option (b): a per-channel rule.** Channels preserve bytes where they can.
  Any transforming channel binds its output to the authenticated archive digest
  and records an explicit transformation contract, per ADR 0002.
- **Option (c): no channels for v0.1.0.** Intake and record only, which matches
  the `.rs9/` above.
- **Recommendation: option (c) now and option (b) as the rule when ESA first
  declares an adapter.** That adapter's spec must then state which outputs
  preserve bytes.

## What would make this wrong

1. **The GitHub tree API is not the Git object tree.** If GitHub's recursive
   tree API reports modes or blob SHAs that differ from the Git objects, or
   omits entries without setting `truncated`, check 4 authenticates against the
   wrong reference.
2. **An honest `git archive` fails.** A Git version or configuration under
   which `git archive` from an annotated tag emits other pax keys, no commit
   comment, other directory modes or extra entries would make honest releases
   fail. That is safe, but it means the header rules are mis-specified.
3. **Tree equality misses a difference.** If two archives with different
   extracted content can both pass check 4 (for example through tar features
   Python's streaming reader normalizes silently), equality is not exact.
4. **A tenant evidence asset turns out necessary.** If a later threat
   (repository compromise with a consistent tag, tree and archive) needs
   evidence that tree equality cannot give, the empty role set is insufficient.
   Such evidence would be a signed provenance trust root.
5. **The result is consumed as more than it says.** If any consumer treats a
   passing result as qualification, legal clearance, publication authority or
   confirmation, the non-claim boundary has failed whatever the fields say.
6. **The ESA conventions do not survive one version.** If ESA itself cannot
   keep the root, notes path or executable rule across releases, those
   conventions belong in configuration, not in the profile.

## Local Links

- [ADR 0022: ESA target and source-tree archive profile](../adr/0022-esa-target-and-source-tree-archive-profile.md)
- [ADR 0004: Ingestion core and evidence profiles](../adr/0004-ingestion-core-and-evidence-profiles.md)
- [Specification: Configuration v1alpha1](rs9-config-v1alpha1.md)
- [Specification: Release record v1alpha1](rs9-release-record-v1alpha1.md)
- [Specification: Qualification record v1alpha1](rs9-qualification-record-v1alpha1.md)
