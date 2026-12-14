# Source-tree archive evidence profile v1alpha1

Status: **Proposed**, for RS9 decision D2. It is not implemented, not
qualified, and not accepted by `rs9.contract validate`. It grants no ingestion,
publication, qualification or confirmation authority. See
[ADR 0022](../adr/0022-esa-target-and-source-tree-archive-profile.md).

Profile identifier: `source-tree-archive.v1alpha1`. First and only target in
scope: ESA v0.1.0. A prerelease rehearsal or a replacement release is outside
this admission and needs its own admission decision (see "Qualification").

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
generic code named. All seven checks run in `evaluate_profile`, in numerical
order, after `authenticate_release` has returned a sealed capture. The generic
core's own refusals therefore always come first; the qualification table
lists them where a case reaches them. Every check that reads asset bytes
reads them from the verified snapshot described under "Byte re-binding" in
check 3, never from the capture directory directly.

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
- **Byte preservation inside RS9.** RS9 never rebuilds, recompresses or
  repacks the captured bytes. The capture directory is *confined*, not
  immutable: its files are ordinary writable files, so confinement is not a
  binding. Binding comes from the snapshot rule under "Byte re-binding" in
  check 3. Whether RS9 *outputs* preserve the bytes is decision D9.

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

**These checks need an RS9-owned raw reader.** They cannot be built on
`inspect_archive` or on Python's `tarfile`/`gzip` modules:

- `tarfile` consumes `g`/`x` pax headers and GNU `L`/`K` long-name headers
  without yielding them as members;
- it reports contiguous (`7`), old-style regular (`\0`) and GNU sparse (`S`)
  members as ordinary files;
- it merges the global `comment` into every member's `pax_headers`, so a
  naive per-member key check would refuse every honest archive;
- it stops at the end-of-archive marker, and Python's `gzip` silently skips
  trailing zero bytes after a member, so neither sees a second gzip member or
  trailing data.

The generic inspector runs first, during authentication, and its streaming
`tarfile` reader shapes which code a malformed archive gets. Probes against
the current `rs9.archives.inspect_archive` showed:

- a malformed *first* header gives `INVALID_ARCHIVE`;
- a malformed *later* header is treated as the end of the archive, so the
  inspector passes a shortened member list. If a declared command member
  lies after it, the inspector refuses with `COMMAND_PATH` instead;
- it never reaches the gzip trailer, so a bad CRC32 or ISIZE, a second gzip
  member and trailing bytes all pass it;
- a missing or partial end-of-archive marker, bad ustar magic, record types
  `7`, `\0`, `S` and `L`, malformed or duplicate pax keys, and directories with
  a non-zero size all pass it.

Those cases are first refused by this profile's raw reader. It does not rely
on the generic inspector for any of them.

The reader parses the gzip framing to end of file and walks the decompressed
stream's 512-byte headers itself. It reads only the verified snapshot (see
"Byte re-binding" below), and starts only after that snapshot's digest has
been compared in full.

The reader applies two separate policies: one to the **physical records**
of the stream and one to the **logical members** they describe. `git archive`
writes a `g` record (named `pax_global_header`, mode `0666`) before the root
directory, so payload rules applied to physical records would refuse every
honest archive.

**Physical-record policy:**

- **Exactly one gzip member, consumed in full.** The reader parses the member
  header, inflates to the end of the deflate stream, checks the CRC32 and
  ISIZE trailer, and requires end of file immediately after the 8-byte
  trailer (`SOURCE_TREE_GZIP`). Header name and mtime are recorded, not
  required; `gzip -n` writes neither.
- **Every header is well formed.** The ustar magic and version are valid,
  each header's checksum is correct, and numeric fields parse
  (`SOURCE_TREE_HEADER`).
- **Complete tar termination.** The stream ends with the two zero blocks of
  the end-of-archive marker, followed only by zero bytes up to the end of the
  decompressed stream. A missing or partial marker is `SOURCE_TREE_HEADER`;
  any non-zero byte after it is `SOURCE_TREE_TRAILING`.
- **Exactly one global `g` record, and it is the first record.** Its payload
  is a well-formed pax record list (each `<length> <key>=<value>\n`, with the
  declared length exact and the payload within a fixed bound). Its only key
  is `comment`, whose value equals the tagged commit SHA. `git archive` writes
  exactly this for a commit or a tag (verified for an annotated tag: the
  commit SHA, not the tag object). Absence, a second `g` record, a `g` record
  anywhere else, a malformed record or any other key is refused
  (`SOURCE_TREE_PAX`). The `g` record's own name, mode, owner and mtime are
  not subject to the logical-member rules.
- **Local `x` records** apply only to the next header, which must be a file
  or directory header. They are well formed and bounded as above, carry only
  the `path` key, and are never followed by another `x` (`SOURCE_TREE_PAX`).
- **No duplicate pax keys** within any record (`SOURCE_TREE_PAX`).
- **Allowed record types:** `g`, `x`, `0` and `5`. `\0`, `7`, `S`, `L`, `K`,
  symlinks (`2`), hard links (`1`) and any `GNU.sparse.*` key are refused
  (`SOURCE_TREE_MEMBER_TYPE`). Symlinks are refused even though the generic
  core accepts in-root symlinks.

**Logical-member policy** (each `0` or `5` header, with any preceding `x`
path applied; global and local keys are told apart by raw record type, never
by `tarfile`'s merged view):

- **Exact modes:** directories `0755`, regular files exactly `0644` or `0755`
  (`SOURCE_TREE_MODE`).
- **Directories have size zero** (`SOURCE_TREE_HEADER`).
- **The root is `<project.id>-<version>`.** For ESA that is `esa-0.1.0`. The
  first logical member must be the root directory entry. Every other member
  lies beneath it (`SOURCE_TREE_ROOT`).
- **No path component equal to `.git`** (`SOURCE_TREE_PROHIBITED`). Other
  exclusions, such as `.serena/` and `.claude/`, are enforced only indirectly:
  check 4 refuses anything not in the tagged tree. Keeping such directories
  out of the tagged tree is ESA's responsibility. v1alpha1 has no
  tenant-configurable prohibited-path list.
- **Owner, group and mtime are recorded, never required.** `git archive`
  writes uid and gid 0 and the commit time.

**Byte re-binding.** `authenticate_release` does not re-hash archive files
or evidence bytes when a profile later reads them, and existing profiles
detect a modified capture directory only through the payload manifest hash.
That manifest leaves out the compression, the pax comment, owner and mtime
fields and trailing bytes. An archive replaced after authentication by a
recompressed copy with identical members would therefore pass tree equality
while the record still names the original digest.

**Where the expected values come from.** `capture.asset_metadata` is an
ordinary dictionary outside the seal: `authenticated_record_hash` checks
`capture.record` and the source bytes, not `asset_metadata`, so editing that
dictionary leaves the seal intact. The expected values therefore come only
from the sealed record. The profile calls `authenticated_record_hash(capture)`
and then takes the unique row in `capture.record["assets"]` whose `name`
matches. Zero or several matching rows are refused (`SOURCE_TREE_REBIND`).
That row supplies `github_asset_id`, `size` and `sha256`; `asset_metadata` is
never used as a reference.

**Order, fixed:** bounded snapshot → complete size and SHA-256 comparison
with the sealed row → inspection. The profile reads each asset it inspects
(the archive and `SHA256SUMS`) **once** into a bounded in-memory snapshot, no
larger than the selection's `asset_bytes` limit. A snapshot that exceeds the
limit, or whose size or digest differs from the sealed row, is refused before
any parsing (`SOURCE_TREE_REBIND`). Every later check reads only that
snapshot, so the hashed bytes are the parsed bytes and nothing can be
replaced between hashing and inspection. The `SHA256SUMS`
canonical-bytes check runs on its snapshot too: canonical syntax alone does
not bind a re-read file to its authenticated digest.

### 4. Exact tree, blob and mode equality with the tagged commit

The profile uses the sealed tree from `rs9.release_core.authenticated_tree`.
Let *T* be the recursive tree entries and *A* the archive members with the
root prefix and its `/` removed (the root entry itself excluded).

**Order within check 4,** which decides the code a case gets:

1. the entry-type rule on *T* (`SOURCE_TREE_ENTRY_TYPE`);
2. the native root-tree-hash recomputation from *A* alone
   (`SOURCE_TREE_ROOT_HASH`);
3. the cross-check of *A* against *T*'s entries (`SOURCE_TREE_SET`,
   `SOURCE_TREE_BLOB`).

An edited, added or removed archive member is therefore refused by step 2.
Step 3 refuses only when the archive is genuine but GitHub's tree entries
disagree with it.

The rules:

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
- **The root tree hash is recomputed natively.** The archive members alone
  give every path, mode (`0644` as `100644`, `0755` as `100755`, directories
  as `40000`) and blob ID. The profile rebuilds the Git tree objects (`<mode> <name>\0<20-byte id>`, Git's
  ordering, `40000` for trees) and requires the root hash to equal the sealed
  record's `tag.tree` (`SOURCE_TREE_ROOT_HASH`). This proves equality with
  the tagged commit's tree without trusting the entries GitHub's tree API
  returned. The API comparison stays as a cross-check.
- **Limit: blob and tree IDs are plain SHA-1.** Git itself uses a
  collision-detecting SHA-1; `hashlib` does not. A chosen-prefix colliding
  blob pair would satisfy these checks. The result also binds each member's
  SHA-256 through the payload manifest hash, and the roster pins the archive
  SHA-256, so a colliding substitute after first intake is still refused.
  The result records `sha1_collision_resistance_asserted: false`.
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
- **`.rs9/project.toml` and `.rs9/releases.toml` exist as `100644` blobs.**
  Any other entry under `.rs9/` must be one of the configuration spec's
  closed set of optional adapter files, also a `100644` blob
  (`SOURCE_TREE_CONFIGURATION`). Every `.rs9/` file present is captured and
  bound (check 6), so ESA can add an adapter later without a new profile
  version.
- **Every `license.files` entry exists as a `100644` blob.** The license
  expression passes the existing SPDX syntax check. RS9 makes no
  legal-sufficiency, reconciliation or compatibility determination.

### 6. Configuration authority and selection mapping

The intent is normalized **only** from the `.rs9/` bytes captured at the tagged
commit and bound to its blobs (`include_configuration=True`, together with
`rs9.bootstrap.require_configuration_authority`).

**What exists today is not enough.** `require_configuration_authority` checks
only that the caller's intent lists the tagged files' SHA-256 digests in
`evidence.inputs`. It never re-normalizes the bytes, so a hand-edited intent
carrying the right digests passes, and the selection is derived from that
intent. The profile therefore adds:

- re-normalize the captured `.rs9/project.toml` and `.rs9/releases.toml`
  (and any adapter files present) with the version derived from the
  selected tag through the `tag` template. Check 5 has already required
  `VERSION` to equal that version;
- require deep equality between that result and the caller's intent,
  ignoring only `targets` and destination hashes (`SOURCE_TREE_INTENT`);
- require the record's `selection_sha256` to equal the hash of the
  selection compiled from the re-normalized intent, including the explicitly
  chosen `limits` (`SOURCE_TREE_SELECTION`).

Parsing, validation and normalization run directly on the authenticated
`.rs9/` bytes, through the same code paths as `rs9.contract validate` and
`normalize`. The existing digest check in `require_configuration_authority`
still runs, as an additional check, not as the semantic proof.

`selection_for_intent` needs a profile branch. Its `source_paths` are exactly:

`license.files` ∪ {every `.rs9/` file in the tagged tree} ∪ {`VERSION`, `docs/releases/<tag>.md`}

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
  "confirmation_issued": false,
  "sha1_collision_resistance_asserted": false
}
```

The result has no field that could carry a stronger claim. ESA's own
non-claims, such as that it is not natively qualified, are neither ingested
nor contradicted. RS9 never executes ESA code under this profile, and no
`[[checks]]` run.

**Authentication is not publication or confirmation.** A successful fresh
capture and profile evaluation establish the authentication facts defined in
this spec and nothing more. Under the existing gate derivation
(`rs9.gates.derive_gates`), a fresh authenticated record yields
`release.authenticated = pass`; this spec does not change that. That gate
grants no publication or confirmation authority. Destination qualification
(no destination exists for ESA) and D7 confirmation stay separate, later
steps. Changing gate derivation would need its own architecture amendment.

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

   Attributes are not the only risk: `git archive` also applies working-tree
   conversion from Git *configuration*. Under `core.autocrlf=true` it writes
   `VERSION` as `0.1.0\r\n`. Step 6 therefore pins the conversion settings.
5. **Create the annotated tag `v0.1.0` directly on the release commit.** Do not
   nest it.
6. **Build the archive from the tag:**
   `git -c tar.umask=0022 -c core.autocrlf=false -c core.eol=lf archive --format=tar --prefix=esa-0.1.0/ v0.1.0 | gzip -n -9 > esa-v0.1.0.tar.gz`

   Run the D8 offline checker on the archive and `SHA256SUMS` before
   uploading. If ESA's Git configuration defines `filter.*` drivers, build in
   an environment without them.
7. **Write `SHA256SUMS`** as exactly one line: the lowercase hex digest, two
   spaces, `esa-v0.1.0.tar.gz`, then LF.
8. **Publish a non-draft, non-prerelease GitHub Release** on `v0.1.0` with
   exactly those two assets, with `target_commitish` the tagged commit or a
   branch name.
9. **Do not tag until the pre-publication gate has passed** (Stage A under
   "Qualification" below). That gate is spec acceptance, implementation,
   hermetic and offline-fixture qualification, and a clean offline-checker
   run (D8) on ESA's candidate commit and archive. ESA has also said it will
   wait for D6 and D7 to be decided. Live acceptance (Stage B) needs the
   published release, so it necessarily comes after tagging.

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
  "repository_id": "<pinned at admission>",
  "tag": "v0.1.0",
  "evidence_profile": "source-tree-archive.v1alpha1",
  "prerelease": "reject",
  "release_id": null,
  "commit": null,
  "tag_object": null,
  "assets": {
    "esa-v0.1.0.tar.gz": {"github_asset_id": null, "size": null, "sha256": null},
    "SHA256SUMS": {"github_asset_id": null, "size": null, "sha256": null}
  },
  "pin_state": "unpinned"
}
```

- **`repository_id` is pinned at admission,** from the repository's numeric
  GitHub ID, before any release exists. A deleted-and-recreated or
  transferred repository with the same name can reproduce identical public Git
  objects. ADR 0002 says a digest authenticates content consistency, not the
  right publisher, so the name alone is not enough.
- **Both assets are pinned by name, GitHub asset ID, size and SHA-256.**
  Deleting and re-uploading identical bytes changes the asset ID without
  changing the digest, so a digest-only pin would miss it.
- **`pin_state` is `unpinned` or `pinned`.** While `unpinned`, the `null`
  fields mean "not yet observed": intake may run, and its result is
  information only. The values are filled only from a reviewed first
  authentication of the published release, never from ESA's say-so. They
  take effect when the role D7 names approves that exact record (Stage B
  below); the entry then becomes `pinned`. In a `pinned` entry every field
  is mandatory and a `null` is invalid.
- **Replacing any pinned value needs its own attended approval** by the D7
  role, naming the old and new values and the reason. Intake never updates a
  pin.
- **Source locks from the stale intake contract.** The authenticated-intake
  spec on the stale local `main` requires an independently supplied source
  lock rather than first-observation pinning. If that contract is adopted,
  the two models must be reconciled before implementation; this spec uses
  first observation plus attended approval.
- **`prerelease` is a cross-check, not a second authority.** The tagged
  `.rs9/releases.toml` is the authority. If the roster value disagrees with
  it, intake is refused; neither value wins.
- **After pinning, a changed value refuses later intakes.** This covers a
  moved tag, a replaced tag object, a re-uploaded asset even with identical
  bytes, and a substituted repository.
- **Admission to the roster grants intake only.**

## Qualification before the profile is usable

Qualification has two stages, so that it does not deadlock against ESA's
release order:

- **Stage A, pre-publication (steps 1 to 4 and the D8 offline check).**
  Everything here runs without an ESA release. When Stage A passes, ESA may
  tag and publish v0.1.0.
- **Stage B, live acceptance (steps 5 and 6).** This runs against the
  published release and ends with D7 approval. Only then is anything
  confirmed and the roster pinned.

If Stage B refuses the published v0.1.0, that release is not accepted and
its tag is spent. Running the D8 offline checker on the exact archive before
upload is what makes this unlikely. **Neither a replacement release nor a
prerelease rehearsal is covered by this admission.** The roster entry fixes
tag `v0.1.0`, its asset names and `prerelease = "reject"`, and step 5 names
v0.1.0. Either path therefore needs a further admission decision before
ESA publishes it, with its own roster entry (tag, version, asset names,
prerelease policy and pins), and step 5 then names that release. Qualification
of this profile cannot complete through either path under the present
admission. The refused v0.1.0 entry keeps its evidence and is never
repurposed for another release.

1. **Specification review.** An independent architecture review of this spec
   and ADR 0022, then RS9 maintainer acceptance.
2. **Implementation by the implementer role, not Claude:**
   - role registration;
   - configuration-spec and ADR 0004 amendments: the closed profile list and
     empty role sets;
   - the sealed `ref`/`tags` accessors;
   - the selection branch;
   - the destination-free intake normalization;
   - **an intake driver.** No current entry point can run this profile:
     `rs9.ingestion` requires a desktop `legacy_ingestion` view (otherwise
     `SHADOW_PROFILE`), and the operator, planner and candidate drivers are
     bootstrap- or destination-bound. The driver chains capture →
     `authenticate_release` → configuration authority with re-normalization
     (check 6) → `evaluate_profile`. Its outputs are the release record, the
     profile result and their hashes, with no destination or publication
     artefact;
   - the raw gzip and tar header reader (check 3);
   - the profile evaluator.
3. **Hermetic tests from synthetic Git repositories built at test time** (no
   network). Each case is one fixture. Unless the row says otherwise, the
   fixture is built before authentication, and its release digests and
   `SHA256SUMS` are recomputed for the mutated bytes, so the generic core
   sees a self-consistent release. Three columns give the expected result:
   - **Pipeline:** the first refusal when a recorded capture directory goes
     through `authenticate_release` (layer A, generic core) and then
     `evaluate_profile` (layer E, this profile). Layer A always runs first.
   - **Checker:** the D8 offline checker on the same commit and files.
     "n/a" means the case needs data the checker does not have.
   - **R:** roster-layer cases, run through the intake driver with roster
     state.

   Every profile rule also has **shared-rule unit tests** on crafted
   inputs. Those cover rules that no self-consistent fixture reaches through
   the pipeline, such as `SOURCE_TREE_VERSION` and `SOURCE_TREE_NOTES` for a
   missing file, which authentication refuses first. A crafted sealed
   capture used in a unit test never counts as a successful real
   authentication.

   **Raw-framing fixtures** (the rows that expect a `SOURCE_TREE_HEADER`,
   `SOURCE_TREE_PAX`, `SOURCE_TREE_MEMBER_TYPE`, `SOURCE_TREE_TRAILING` or
   `SOURCE_TREE_GZIP` code) place the malformed record **after every declared
   command member**, just before the end-of-archive marker. As check 3
   records, the generic reader treats a malformed later header as the end
   of the archive. A malformation before a command member would therefore
   surface as `COMMAND_PATH` instead.

   **Parity:** where the Pipeline and Checker columns give the same code,
   both must come from the same shared function.

   | Case (fixture; mutation timing) | Pipeline | Checker |
   |---|---|---|
   | Canonical archive (`tar.umask=0022`, `gzip -n`) | pass | pass |
   | Canonical archive's `g` record, mode `0666` (also a unit test) | pass | pass |
   | Archive built with the default umask (`0664`/`0775`) | E `SOURCE_TREE_MODE` | `SOURCE_TREE_MODE` |
   | Lightweight tag (the generic core accepts an empty `tag_objects`) | E `SOURCE_TREE_TAG` | `--tag`: `SOURCE_TREE_TAG`; `--candidate`: n/a |
   | Nested annotated tag (a tag of a tag) | E `SOURCE_TREE_TAG` | `--tag`: `SOURCE_TREE_TAG`; `--candidate`: n/a |
   | Third release asset | E `SOURCE_TREE_ASSET_SET` | n/a |
   | `SHA256SUMS`: uppercase hex; one-space `*` marker; BOM; blank line | A `CHECKSUM_FORMAT` | `CHECKSUM_FORMAT` |
   | `SHA256SUMS`: two-space `*name` (parsed as a different name) | A `CHECKSUM_MISMATCH` | `CHECKSUM_MISMATCH` |
   | `SHA256SUMS`: `./` prefix | A `UNSAFE_PATH` | `UNSAFE_PATH` |
   | `SHA256SUMS`: duplicate line | A `DUPLICATE_CHECKSUM` | `DUPLICATE_CHECKSUM` |
   | `SHA256SUMS`: self-entry | A `CHECKSUM_MISMATCH` | `CHECKSUM_MISMATCH` |
   | `SHA256SUMS`: canonical line, wrong digest | A `CHECKSUM_MISMATCH` | `CHECKSUM_MISMATCH` |
   | `SHA256SUMS`: CRLF; a second line naming another file; no final LF (all pass the generic parser) | E `SOURCE_TREE_CHECKSUMS` | `SOURCE_TREE_CHECKSUMS` |
   | Archive made from a different commit | E `SOURCE_TREE_PAX` | `SOURCE_TREE_PAX` |
   | A non-command member edited, added or removed (tree entries genuine) | E `SOURCE_TREE_ROOT_HASH` | `SOURCE_TREE_ROOT_HASH` |
   | Archive built with `export-subst`, `export-ignore` or `core.autocrlf=true` | E `SOURCE_TREE_ROOT_HASH` | `SOURCE_TREE_ROOT_HASH` |
   | Archive and `api/tree.json` entries both edited consistently, `sha` field unchanged | E `SOURCE_TREE_ROOT_HASH` | n/a |
   | Genuine archive, a non-selected `api/tree.json` entry's blob edited, `sha` field unchanged | E `SOURCE_TREE_BLOB` | n/a |
   | `api/tree.json` edited **after** authentication | E `INPUT_CHANGED` (sealed accessor) | n/a |
   | Symlink in the tree with an in-root target (the generic core accepts it) | E `SOURCE_TREE_MEMBER_TYPE` | `SOURCE_TREE_MEMBER_TYPE` |
   | Symlink with a target outside the root | A `UNSAFE_LINK` | `UNSAFE_LINK` |
   | Hard-link member (crafted archive) | A `UNSAFE_LINK` | `UNSAFE_LINK` |
   | Submodule (`git archive` emits an empty `0755` directory and `.gitmodules`) | E `SOURCE_TREE_ENTRY_TYPE` | `SOURCE_TREE_ENTRY_TYPE` |
   | Extra executable file | E `SOURCE_TREE_EXECUTABLES` | `SOURCE_TREE_EXECUTABLES` |
   | Declared command not executable (tree mode `100644`) | A `COMMAND_PATH` | `COMMAND_PATH` |
   | `VERSION` present with the wrong content | E `SOURCE_TREE_VERSION` | `SOURCE_TREE_VERSION` |
   | `VERSION`, notes or a license file absent from the tagged tree | A `MISSING_EVIDENCE` | `MISSING_EVIDENCE` |
   | Non-NFC path in the tagged tree | A `NON_NFC_PATH` (tree-entry validation, before the archive) | `NON_NFC_PATH` |
   | Backslash in a tagged tree path | A `UNSAFE_PATH` | `UNSAFE_PATH` |
   | Non-NFC or backslash member in a crafted archive (clean tree) | A `NON_NFC_PATH` / `UNSAFE_PATH` | same |
   | Duplicate member (crafted archive) | A `DUPLICATE_MEMBER` | `DUPLICATE_MEMBER` |
   | Second root (crafted archive) | A `ARCHIVE_ROOT` | `ARCHIVE_ROOT` |
   | Member count, member size, decompressed size or ratio over the effective limits | A `ARCHIVE_LIMIT` | `ARCHIVE_LIMIT` |
   | Selected source file over the effective `source_bytes` | A `MISSING_EVIDENCE` | `MISSING_EVIDENCE` |
   | Asset over the effective `asset_bytes` | A `MISSING_EVIDENCE` | `MISSING_EVIDENCE` |
   | Sources plus assets over the effective `capture_bytes` | A `FETCH_LIMIT` | `FETCH_LIMIT` |
   | Malformed first header (bad header checksum) | A `INVALID_ARCHIVE` | `INVALID_ARCHIVE` |
   | Second `g` record followed only by the end-of-archive marker | A `INVALID_ARCHIVE` | `INVALID_ARCHIVE` |
   | Later header with a bad checksum or bad ustar magic | E `SOURCE_TREE_HEADER` | `SOURCE_TREE_HEADER` |
   | Missing or partial end-of-archive marker; directory with non-zero size | E `SOURCE_TREE_HEADER` | `SOURCE_TREE_HEADER` |
   | Non-zero bytes after the end-of-archive marker | E `SOURCE_TREE_TRAILING` | `SOURCE_TREE_TRAILING` |
   | Second gzip member; non-zero bytes after the gzip trailer; bad CRC32; bad ISIZE | E `SOURCE_TREE_GZIP` | `SOURCE_TREE_GZIP` |
   | No `g` record; second `g` record followed by a member; `g` record with an extra key; malformed or over-long pax record; duplicate pax key; `x` record with a non-`path` key | E `SOURCE_TREE_PAX` | `SOURCE_TREE_PAX` |
   | Record types `7`, `\0`, `S`, `L` or `K`; a `GNU.sparse.*` key | E `SOURCE_TREE_MEMBER_TYPE` | `SOURCE_TREE_MEMBER_TYPE` |
   | Archive bytes changed **after** authentication (header-only edit; recompressed copy with an unchanged member manifest) | E `SOURCE_TREE_REBIND` | n/a |
   | `SHA256SUMS` replaced **after** authentication with different canonical bytes | E `SOURCE_TREE_REBIND` | n/a |
   | `asset_metadata` edited **after** authentication to match a recompressed archive (sealed record unchanged) | E `SOURCE_TREE_REBIND` | n/a |
   | Hand-edited intent with correct input digests, changing a field authentication does not constrain (`project.summary`, or `prerelease = "allow"` on a non-prerelease release) | E `SOURCE_TREE_INTENT` | n/a |
   | Caller selection whose `limits` differ from the selection compiled from the re-normalized intent | E `SOURCE_TREE_SELECTION` | n/a |
   | Roster `repository_id` or `prerelease` disagrees with the capture or the tagged `.rs9/` | R roster refusal | n/a |
   | Asset deleted and re-uploaded with identical bytes after pinning | R roster refusal (asset ID) | n/a |

   The generic-core codes in this table were confirmed by probes against the
   current `rs9.archives.inspect_archive` and `rs9.release_core` helpers,
   except the authentication-order rows (source, asset and aggregate bounds,
   tree-entry validation). Those follow from reading `_authenticate_release`
   and must be confirmed when the fixtures are built.

4. **Offline captured-fixture authentication.** A recorded capture directory
   (`api/*.json` and `assets/`) for a synthetic release passes
   `authenticate_release` and `evaluate_profile`. Mutating each sealed file is
   detected.
5. **Live read-only authentication** of the published v0.1.0, after any
   optional prerelease rehearsal (D8), with a fresh capture.
6. **Approval of the exact resulting record and profile-result hashes** by the
   role D7 names, under the attended-approval rule of the
   [qualification record](rs9-qualification-record-v1alpha1.md).

The profile is "usable" for ESA only after steps 1 to 6. Before that, any
RS9 output about ESA is information, not confirmation.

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

  `rs9 source-tree-archive check --archive FILE --checksums FILE --git-dir DIR (--candidate COMMIT --tag-name TAG | --tag TAG)`

  - **`--candidate` mode, before tagging.** It checks the archive against a
    commit, with the tag name used only for the notes path and asset names.
    No tag checks are performed, because no tag exists yet.
  - **`--tag` mode, after tagging.** It also runs check 1's local part: the
    name resolves to exactly one annotated tag object, which points directly
    at the commit.
  - **What it runs, in order.** It does not fabricate a release capture to
    reuse the evaluator. After step 1 it runs the same steps as
    `authenticate_release` followed by `evaluate_profile`, in the same
    order, through the same functions, so that a case refused by both gets
    the same code:
    1. **Configuration (checker only).** Resolve the commit (`--candidate`,
       or the tag's target in `--tag` mode). Read the `.rs9/` blobs from it,
       validate and normalize them with the version derived from the tag
       name, and compile the selection. The effective limits are the result
       of `rs9.release_core.validate_selection` on that selection: its
       explicit `limits` merged over `DEFAULT_LIMITS`, exactly as
       `authenticate_release` obtains them. Require the tag name to equal the
       normalized release tag, and the two local file names to equal the
       selected asset names. Source paths, command mappings and license paths
       below come from this result. Configuration errors are refused here
       first; the live pipeline meets them only at check 6, so these cases
       have no parity requirement.
    2. **Tree entries.** Read the commit's tree with `git ls-tree -r -t -z
       --full-tree <commit>`. `-t` is required, because without it the
       directory entries that check 4 compares are missing. Validate every
       entry path as authentication does (`NON_NFC_PATH`, `UNSAFE_PATH`), and
       refuse duplicate paths (`TREE_MISMATCH`).
    3. **Local inputs and bounds** (the shared local-input step):
       - every selected source path must be a `100644` or `100755` blob in the
         tree, no larger than the effective `source_bytes`. A missing or
         oversized source is `MISSING_EVIDENCE`, as when authentication reads
         it;
       - read the archive and `SHA256SUMS` into bounded in-memory snapshots,
         each no larger than the effective `asset_bytes`, otherwise
         `MISSING_EVIDENCE`;
       - count the source bytes, then each asset in name order, against the
         effective `capture_bytes`, otherwise `FETCH_LIMIT`.
    4. **Generic checksums.** Parse `SHA256SUMS` with the generic parser
       (`CHECKSUM_FORMAT`, `UNSAFE_PATH`, `DUPLICATE_CHECKSUM`) and require
       agreement with the measured archive SHA-256 (`CHECKSUM_MISMATCH`). A
       canonical line with a wrong digest is refused here.
    5. **Generic archive inspection.** Run the generic inspector on the
       archive snapshot with the selected asset row and the effective limits:
       path safety, the single root, duplicate members, privileged modes,
       links, member count, member size, decompressed size and compression
       ratio (`ARCHIVE_LIMIT`), and the command policy (`COMMAND_PATH`).
    6. **Profile checks.** Check 1's local part in `--tag` mode; check 2's
       canonical `SHA256SUMS` bytes; check 3's physical and logical rules,
       with the global pax `comment` compared to the resolved commit; check 4
       against the commit's tree, in check 4's order; then check 5.
  - **Shared functions.** Each rule and bound in steps 2 to 6 is one function
    that both callers use, taking in-memory bytes rather than a path:
    - the tree-entry validation and the local-input bounds are factored out
      of `_authenticate_release`. This is a behaviour-preserving refactor of
      the generic core, gated by its existing tests;
    - the generic inspector gains an entry point that takes a verified
      snapshot. `inspect_selected_archive` takes a capture path today
      (`release_core.py:351`), so this is an additive change;
    - the live pipeline calls these functions on the snapshot verified
      against the sealed record, and the checker calls them on its local
      snapshots;
    - the parity cases in the qualification table test that both callers
      give the same refusals.
  - **What it does not run:** the GitHub asset inventory, the uploaded state
    and the GitHub `digest` agreement from check 2; the sealing of API data
    from check 1; and every comparison with a sealed release record, its
    `selection_sha256` or a caller-supplied intent from checks 3 and 6. Its
    output lists these as "not performed".

  It makes no network calls. Its output is labelled non-authoritative. It lets ESA catch mode, attribute and checksum mistakes
  before burning the tag.
- **Option (b): a public prerelease rehearsal.** ESA publishes a public
  prerelease such as `v0.1.0-rc.1` with `prerelease = "allow"` in that tag's
  `.rs9/releases.toml`, its own `VERSION`, notes, root `esa-0.1.0-rc.1/` and
  asset name. It is end-to-end but public, and it needs a second release
  commit. It also needs its own admission decision and roster entry before
  ESA publishes it, because ESA's admission covers v0.1.0 only.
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

1. **The native root-hash recomputation is wrong.** Check 4 no longer trusts
   GitHub's tree API entries: it rebuilds the tree objects from the archive and
   compares the root hash with the sealed `tag.tree`. If that rebuild differs
   from Git's own tree encoding (ordering, mode strings, empty directories),
   honest releases fail, which is safe; if it accepts a tree Git would encode
   differently, equality is not proved.
2. **An honest `git archive` fails.** A Git version or configuration under
   which `git archive` from an annotated tag emits other pax keys, no commit
   comment, other directory modes or extra entries would make honest releases
   fail. That is safe, but it means the header rules are mis-specified.
3. **Tree equality misses a difference.** If two archives with different
   extracted content can both pass check 4 (for example through tar features
   the raw reader in check 3 fails to refuse, or a SHA-1 collision before the
   archive digest is pinned), equality is not exact.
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
