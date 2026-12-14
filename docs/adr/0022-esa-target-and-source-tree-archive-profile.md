# ADR 0022: Admit ESA as a target with a source-tree archive evidence profile

Status: **Accepted** on 2026-12-14 by RS9 maintainer decision (RS9 decision D2),
as drafted at commit e8cd6ea. Acceptance settles the design only. Nothing here
is implemented or qualified yet. Decisions D6 to D9 were decided the same day,
as recommended (see "Review status"). No ingestion, publication, qualification or confirmation
authority is granted to ESA, to its release, or to whoever runs an intake
against it. Specification:
[source-tree archive v1alpha1](../specs/rs9-source-tree-archive-v1alpha1.md).

## Context

Ephemeral Snowflake Artificer (ESA) is a Python 3.9+ standard-library source
tree: `bin/` entry points, `src/esa/`, `recipes/`, legal files and release
notes. It has no packaging metadata and no runtime dependencies. For v0.1.0 ESA
has chosen RS9's B0 route ([ADR 0002](0002-github-release-sole-ingestion-authority.md)):

- a published, non-draft GitHub Release on the annotated tag `v0.1.0`;
- exactly two uploaded assets:
  - `esa-v0.1.0.tar.gz`, made with `git -c tar.umask=0022 archive` and
    `gzip -n -9`, with the single root `esa-0.1.0/` and modes `0644`/`0755`;
  - `SHA256SUMS`, one line covering the archive;
- `.rs9/` configuration in the tagged tree.

ESA will not tag until RS9 settles D2, D6 and D7.

RS9 cannot authenticate that release today:

1. **Authentication needs a closed evidence profile.** It requires an
   `[evidence]` table naming one, whose evidence roles must equal that
   profile's role set exactly (`src/rs9/releases.py`, `src/rs9/profiles.py`
   `evidence_policy`; [config spec](../specs/rs9-config-v1alpha1.md)
   "Evidence table amendment").
2. **No existing profile fits ESA.** The code defines four profiles in
   `src/rs9/evidence_profile_roles.py`:

   | Profile | Roles | Why it does not fit ESA |
   |---|---|---|
   | `tauri-desktop-archive.v1alpha1` | `provenance`, `sbom-spdx`, `third-party-notices`, `npm-wrapper` | Inspects native desktop payloads: ELF and Mach-O binaries, shared-library dependencies, desktop entries, PNG icons, and an npm wrapper corroborated against the registry. ESA has no native binary, no desktop entry, no SBOM and no npm package. Every role would be a fabricated asset. |
   | `tauri-desktop-archive.v1alpha2` | same as v1alpha1 | Same payload model as v1alpha1, plus repository-authority checks. Same mismatch. |
   | `npm-package-archive.v1alpha1` | `provenance`, `notice` | Requires a `package/package.json` root, the `npm-package-bin` command policy and Node shebangs. ESA's root is `esa-<version>/`, it has no `package.json`, and its entry points are shell and Python. |
   | `npm-root-receipt-archive.v1alpha1` | `root-package-receipt` | Validates a Theme Forge producer receipt with fixed package identities. It is literally scoped to named Theme Forge packages. |

   None of the four checks the property ESA's release is built on: the archive
   is an exact export of the tagged tree. Neither does the generic core. It
   binds only the selected `source_paths` blobs, accepts in-root symlinks,
   does not require exact modes, and accepts lightweight tags (an empty
   `tag_objects` chain). Its `target_basis` field records only whether the
   release's `target_commitish` is a commit SHA.
3. **The nearest committed tenant path also does not fit.** That path is
   `src/rs9/python_cli_release.py`, which requires a wheel and sdist pair and a
   tagged `pyproject.toml`. ESA has none of these.
4. **ESA is not a target.** No RS9 roster, configuration or document names ESA.

**Source discrepancies the maintainer should know about:**

- **The documented profile lists are out of date, and differ from each
  other.** ADR 0004 lists two profiles (`tauri-desktop-archive.v1alpha1` and
  `npm-package-archive.v1alpha1`). The configuration spec lists three. The
  code has four: `npm-root-receipt-archive.v1alpha1` is in `PROFILE_ROLES`
  but in neither document.
- **Empty evidence lists are a latent, not a live, disagreement.** The
  configuration spec and ADR 0004 say `[evidence].assets` is a "nonempty
  list". `src/rs9/releases.py` has no non-empty check: it requires the role
  set to equal `PROFILE_ROLES[profile]` exactly. No registered profile has an
  empty role set, so an empty list is refused today (`EVIDENCE_ROLES`). It
  becomes reachable once an empty-role profile is registered.
  `rs9.release_core.validate_selection` accepts an empty list
  unconditionally. This ADR depends on that point (Decision 3).
- **The earlier intake documents cite a tree that is not this branch's base.**
  ESA's earlier intake and B0 response documents cite an intake roster
  (`operators/intake/targets.json`, schema `rs9.operational-targets.v1alpha1`)
  and intake specs (`rs9-authenticated-intake-v1alpha1`,
  `rs9-operational-intake-v1alpha1`). They also cite ADRs 0009–0015. All of
  these exist only on local `main` at `1b019c7`. That commit is not an
  ancestor of the current `origin/main` tip `f23caa1`, which this ADR is
  written against. At `f23caa1` there is no intake roster, there are no
  intake specs, and ADRs 0009–0015 are absent. The working tree of the stale
  checkout also has untracked ADR drafts numbered 0020 and 0021. **This ADR
  takes number 0022 so that it collides with none of those.**

## Decision (proposed)

1. **Admit ESA as an RS9 intake target**:
   - target identifier `esa`;
   - repository `Knowledge-Forge-AI/ephemeral-snowflake-artificer`, which ESA
     must confirm;
   - release `v0.1.0` only. A prerelease rehearsal or a replacement
     release needs its own admission decision and roster entry before ESA
     publishes it.

   Admission covers intake only: capture, byte authentication, profile
   evaluation and an audit record. **ESA's `.rs9/` declares no adapter files.
   Admission therefore creates no publication target, destination or channel**
   (see D9).
2. **Add one closed profile, `source-tree-archive.v1alpha1`.** It authenticates
   a release whose single payload is a gzip-compressed tar that RS9 proves
   equal, member for member, to the tagged Git tree. Its native checks are
   listed in the spec:
   - an annotated-tag chain of exactly one tag object;
   - a closed release asset set;
   - canonical `SHA256SUMS` bytes;
   - raw header rules, applied while streaming and never extracting to a
     filesystem;
   - exact tree, blob and mode equality with the tagged commit;
   - `VERSION`, release notes, layout and legal-file presence;
   - fixed non-claim fields in the result.
3. **The role set is empty: `{}`.** ESA's two-asset shape suffices: the archive
   is the payload and `SHA256SUMS` is the `[evidence].checksums` file.
   ESA does **not** add `provenance`, `notice` or other evidence assets:
   - A tenant-uploaded provenance file would be an unsigned assertion about
     how the archive was built. RS9 would record it and could not rely on it,
     the same limit stated for producer receipts in
     `src/rs9/current_npm_profile.py`. Tree equality proves the property such a
     file would assert, independently.
   - A detached notice would duplicate `LICENSE`, `NOTICE` and
     `COMMERCIAL-LICENSE.md`. Those files are already inside the archive and
     already bound to tagged blobs.

   Adopting this requires amending the configuration spec and ADR 0004 from
   "nonempty list" to "a list equal to the profile's role set, which may be
   empty". The validators need no change for this: registering the empty
   role set is enough.
4. **Identifier: `source-tree-archive.v1alpha1`.** It follows the existing
   `<artifact-form>-archive.vN` style (`tauri-desktop-archive`,
   `npm-package-archive`, `npm-root-receipt-archive`).
   - It names what RS9 verifies, a source-tree archive. It does not name the
     tenant's language.
   - `python-source-archive` was considered and rejected. The profile checks
     nothing Python-specific: it does not interpret `runtime.constraint`,
     import code or parse Python. A Python name would imply checks RS9 does
     not perform, which is the kind of claim inflation this profile exists to
     prevent.
   - The name does **not** generalize admission. The profile stays closed,
     `v1alpha1` is specified and qualified against ESA alone, and any second
     tenant needs its own review. Several conventions in it are ESA's: root
     `<project.id>-<version>`, notes at `docs/releases/<tag>.md`, and every
     executable being a declared command. A second tenant with different
     conventions needs a successor version, not new fields in `v1alpha1`.
5. **Configuration authority comes from the tagged tree, and is
   re-derived.** The intent used to build the selection must be the one
   normalized from the `.rs9/` bytes of the tagged commit. Today
   `rs9.bootstrap.require_configuration_authority` checks only that the
   caller's intent *names* the tagged files' SHA-256 digests in its
   `evidence.inputs`. It does not re-normalize those bytes, so a hand-edited
   intent with the right digests (a different repository, commands, tag or
   prerelease policy) would pass. This profile therefore re-normalizes the
   captured `.rs9/` bytes and requires the caller's intent to equal the
   result, and requires the selection hash to equal the selection derived
   from it (spec, check 6). This is new behaviour, not existing behaviour.
6. **The target roster location is the maintainer's decision.** The roster
   entry in the spec is given as content, not as a file path, because the
   current tip has no intake roster (see the discrepancies above). The
   maintainer must say where it lives before implementation.

## Consequences

- **ESA's two-asset B0 release becomes authenticable** in two stages. A
  pre-publication stage (review, implementation, hermetic and offline
  qualification, and an offline check of ESA's candidate) lets ESA tag and
  publish. Live authentication of the published release and D7 approval
  follow. No ESA receipt, CI verdict or producer attestation becomes an RS9
  input.
- **Authentication is not confirmation.** Under the existing gate
  derivation, a fresh authenticated record yields
  `release.authenticated = pass`. That grants no publication or confirmation
  authority; destination qualification and D7 confirmation stay separate.
- **RS9 gains a strong source-equality proof for one tenant:** every archive
  byte and mode is tied to the tagged tree. RS9 makes no claim about native
  qualification, runtime behaviour, signatures or legal sufficiency. The
  result records these as fixed `false` fields.
- **ESA must change several things before tagging:** `.rs9/` files, `VERSION`,
  the release notes path, `tar.umask=0022`, archiving from the tag, no
  `export-ignore`/`export-subst`/EOL attributes, Git index modes, and the exact
  `SHA256SUMS` bytes. The spec lists them in full under "What ESA must do".
- **The generic core needs these additive changes:**
  - seal `api/tags.json` and `api/ref.json` at authentication, as it already
    seals the tree and the release metadata;
  - a bounded in-memory snapshot of each inspected asset, verified against
    the size and SHA-256 in the sealed record row before parsing, never
    against the unsealed `asset_metadata` dictionary, because the capture
    directory is confined but not immutable (spec, check 3);
  - the tree-entry validation and the source, asset and aggregate capture
    bounds factored out of `_authenticate_release` into shared functions,
    as a behaviour-preserving refactor, so the offline checker applies them
    identically (spec, D8);
  - an RS9-owned raw reader for the gzip framing and the 512-byte tar
    headers, which Python's `tarfile` hides. It has its own inflation
    budget over every byte it inflates (spec, check 3);
  - an intake driver: no current entry point runs a non-desktop profile
    without a destination file and a desktop shadow view (spec,
    "Qualification").

  The release record schema does not change.
- **Two documentation amendments go with adoption:** the configuration spec's
  closed profile list (which should also add the missing
  `npm-root-receipt-archive.v1alpha1`) and its "nonempty" evidence wording.
- **Decisions D6, D7, D8 and D9 were decided on 2026-12-14** as the spec
  recommends (see "Review status"). Until the maintainer approves an exact
  record under D7, after qualification Stage B, any intake result for ESA is
  information, not RS9 confirmation.

## What would make this wrong

1. **A tenant-supplied evidence asset adds verifiable authority.** If a signed
   provenance file whose trust root RS9 accepts would add authority that tree
   equality does not, the empty role set gives that up. No such trust root
   exists today ([qualification record](../specs/rs9-qualification-record-v1alpha1.md)).
2. **The archive-side tree rebuild is not Git's.** The design recomputes the
   root tree hash from the archive and compares it with the sealed commit
   tree, so it does not trust GitHub's tree API entries. If that rebuild
   diverges from Git's tree encoding, equality is not proved.
3. **The archive is not a byte-faithful export of the tree.** The design
   assumes `git archive` under ESA's settings emits exactly the tracked tree
   (paths, blob bytes, modes) plus directory entries and one global pax
   header. Attributes, filters or a Git version that change this would make
   honest releases fail, which is safe, or would show the equality rule is
   mis-specified.
4. **A second tenant shows the name is too broad.** If a second tenant needs a
   different root, notes path or executable rule, the conventions belong in
   configuration fields of a successor schema. The profile name should then be
   revisited instead of overloaded.
5. **Admission is read as permission to publish.** If anyone treats ESA's
   admission or a passing profile result as publication or confirmation
   authority without D7 and the mandatory gates, this ADR's boundary has
   failed.

## Review status

- **Fresh-context adversarial review: done, before the designated review.**
  A reviewer that did not write these drafts checked them against the RS9 code and ran `git archive`,
  `gzip` and `tarfile` experiments. It raised fifteen findings, all accepted.
  The amendments are the re-derived configuration authority, the raw gzip and
  tar reader, byte re-binding, native root-hash recomputation, the
  `repository_id` and `SHA256SUMS` pins, the adapter-file allowance, the
  intake driver, the corrected source discrepancies and the pinned
  `git archive` conversion settings.
- **Designated architecture review: run on the 915400e drafts.** The
  maintainer ran it on 2026-12-14, outside the drafting environment. It
  reviewed the original drafts, not the fresh-context amendments, and
  recommended revising before acceptance. Its nine findings and their
  dispositions:

  | Finding | Severity | Status at the fresh-context amendments | Disposition |
  |---|---|---|---|
  | D2-01: inspection not bound to authenticated bytes | blocking | Partly fixed (archive re-hash only) | Accepted. A bounded snapshot of the archive and `SHA256SUMS`, with size and SHA-256 verified before parsing. "Read-only" corrected to "confined, not immutable". Recompression and checksum-replacement tests added. |
  | D2-02: config authority helper is not a semantic proof | major | Fixed (re-normalization and selection equality) | Accepted. Selection equality now names the explicit `limits`, parsing runs on the authenticated bytes, and the digest helper stays as an extra check. |
  | D2-03: pins miss re-uploads and repository substitution | major | Partly fixed (`repository_id` and the `SHA256SUMS` digest) | Accepted. Both assets pinned by name, asset ID, size and SHA-256, with explicit `unpinned`/`pinned` states, approval for replacement, an identical-byte re-upload test, and a note on the stale source-lock model. |
  | D2-04: physical headers and logical members need separate rules | major | Partly fixed (raw reader) | Accepted. Separate physical-record and logical-member policies; the `g` record is exempt from payload rules; pax length, size and duplicate-key rules; zero-size directories; complete termination. |
  | D2-05: qualification and tagging deadlock | blocking | New | Accepted. Stage A (pre-publication) gates tagging; Stage B (live authentication and D7 approval) follows publication; a refused release is spent. (Its replacement, first written as a patch release under this admission, was narrowed by R3 below.) |
  | D2-06: offline checker cannot run its stated checks | major | Partly fixed (remote parts excluded) | Accepted. Separate `--candidate` and `--tag` modes, `git ls-tree -r -t -z --full-tree`, and remote checks listed as not performed. |
  | D2-07: authentication conflated with confirmation | major | New | Accepted. The spec now states that `release.authenticated` passes from the authenticated record under existing gates, and grants no publication or confirmation authority. |
  | D2-08: ADR 0004 lists two profiles | minor | Fixed | No further change. |
  | D2-09: empty evidence is not accepted today | minor | Fixed | No further change. |

- **Designated re-review: run on b7ea94d.** The maintainer re-ran the
  designated review on 2026-12-14. It found D2-02, D2-03, D2-04, D2-05, D2-07,
  D2-08 and D2-09 met, D2-01 and D2-06 partly met, and four new findings. It
  recommended revising before acceptance; none of the new findings is
  blocking. Dispositions:

  | Finding | Severity | Disposition |
  |---|---|---|
  | R1 (completes D2-01): the snapshot's expected digest comes from the unsealed `asset_metadata` | major | Accepted. Expected values come only from the unique matching row of the sealed `capture.record["assets"]`, after `authenticated_record_hash`. The order is fixed as snapshot → full digest comparison → inspection. Test added for an edited `asset_metadata` with a recompressed archive. |
  | R2 (completes D2-06): the offline checker could pass a wrong checksum and had no executable definition | major | Accepted. The checker now has an explicit five-step algorithm, including checksum-to-archive digest equality, local normalization with explicit limits and a tag-name check. Comparisons with a sealed record and with a caller's intent are listed as not performed. No capture is fabricated; rule logic is shared. A canonical-but-wrong checksum test is added. |
  | R3: rehearsal and patch-release recovery are outside the admission | major | Accepted, using the reviewer's second option. Both paths need a further admission decision and their own roster entry before publication. Qualification cannot complete through them under the present admission, and the v0.1.0 entry is never repurposed. |
  | R4: required test codes contradict the pipeline order | minor | Accepted. Tests are split into evaluator-level tests (`SOURCE_TREE_*` codes) and pipeline-level tests, which expect the generic core's earlier refusals (`COMMAND_PATH`, `MISSING_EVIDENCE`). Generic codes are not remapped. |

- **Designated re-review: run on 01c03ba.** The maintainer ran it on
  2026-12-14 against the b7ea94d..01c03ba diff. It found R1 and R3 met, and
  D2-01 fully met at specification level. R2 and R4 were partly met, and
  D2-06 not yet met. It raised two new findings, recommended revising before
  acceptance, and found nothing blocking. Dispositions:

  | Finding | Severity | Disposition |
  |---|---|---|
  | R5 (completes R2 and D2-06): the offline checker skips the generic selection, path and archive checks | major | Accepted. The checker now normalizes configuration first, and derives the same effective limits as intake from `validate_selection`. It then runs the generic inspector (path safety, duplicates, member, size and ratio bounds, command policy) before the profile rules. The inspector and the profile rules take a verified in-memory snapshot, so both callers share them; this needs an additive change to `inspect_selected_archive`. Parity cases added for non-NFC and backslash paths, duplicate members and exceeded bounds. The source-file and aggregate capture bounds were still missing here; R7 below adds them. |
  | R6 (completes R4): every table row was required to refuse at the evaluator | minor | Accepted. Each case now names its layer: shared-rule unit, authentication pipeline, profile evaluator, roster and intake, or offline checker. It must refuse with its code at that layer only. Earlier generic refusals stay as documented, and crafted sealed captures never count as real authentication. Cases run by both the pipeline and the checker must give the same refusal. |

- **Designated re-review: run on 18f6643.** The maintainer ran it on
  2026-12-14 against the 01c03ba..18f6643 diff. It found D2-06, R2, R4, R5
  and R6 partly met, with the remaining gaps raised as R7 and R8. It
  confirmed that the new claims about `validate_selection`, `DEFAULT_LIMITS`
  and the path-based `inspect_selected_archive` are correct. It recommended
  revising before acceptance, with nothing blocking. Dispositions:

  | Finding | Severity | Disposition |
  |---|---|---|
  | R7 (completes R5, R2 and D2-06): the offline checker obtained the effective limits but did not enforce `source_bytes` or `capture_bytes` | major | Accepted. D8 gains a shared local-input step. It bounds every selected source by `source_bytes` and each asset snapshot by `asset_bytes` (`MISSING_EVIDENCE`), and counts sources then assets against `capture_bytes` (`FETCH_LIMIT`), in authentication's order. Parity fixtures cover an oversized source file, an oversized asset and aggregate overflow. |
  | R8 (completes R6 and R4): the grouped table rows conflicted with execution order | minor | Accepted. Every row is now one fixture with its mutation timing, its first refusal through the pipeline, and its offline-checker result. `./` gives `UNSAFE_PATH`; a malformed first header gives `INVALID_ARCHIVE`; symlinks (refused at check 3) are separate from submodules (check 4). A tree edit after authentication gives `INPUT_CHANGED`. The root-hash and tree-API cross-check cases use pre-authentication fixtures. |

  **Further gaps of the same kind, found by the author's own audit** of the
  table and D8 against the code, with probes of the generic inspector and
  checksum parser. All are fixed in the same commit:

  - **Check order.** The spec said checks 1 to 3 ran "during or immediately
    after" authentication, which left their layer ambiguous. All seven
    checks now run in `evaluate_profile` after authentication, so generic
    refusals always come first.
  - **The generic reader stops early** (*corrected after the 95ffa70
    review*). Probes showed it passing some malformed archives, sometimes
    as a shortened member list. The general form of that claim was wrong.
    On a short stream, gzip read-ahead reaches the trailer, so trailer
    faults give `INVALID_ARCHIVE`. A terminal `L`, `K` or `x` record also
    gives `INVALID_ARCHIVE`. What the generic core does depends on the
    fixture, so the spec no longer makes general claims about it. It states
    fixture constraints instead (see the 95ffa70 entry below).
  - **Order within check 4.** It was undefined, so an edited member could
    give `SOURCE_TREE_BLOB` or `SOURCE_TREE_ROOT_HASH`. The order is now:
    entry types, then the native root hash from the archive alone, then the
    tree-API cross-check.
  - **Tree-entry path validation.** Authentication validates every tree
    path before reading the archive, so non-NFC and backslash tree paths
    are refused there. D8 now runs the same validation and duplicate check.
  - **D8 checksum order.** D8 now runs the generic checksum parse and
    agreement before generic inspection, and the profile's canonical-bytes
    rule after it, as the pipeline does.
  - **Checksum variants split.** CRLF, a second line and no final LF pass
    the generic parser and reach the profile. Uppercase hex, BOM, blank
    lines and a one-space `*` give `CHECKSUM_FORMAT`. A two-space `*name` or
    a self-entry gives `CHECKSUM_MISMATCH`; a duplicate line gives
    `DUPLICATE_CHECKSUM`.
  - **Check 6's version source.** Check 6 re-normalized with the version
    "read from `VERSION`", which conflicted with check 5 testing `VERSION`.
    It now uses the version derived from the tag.
  - **Unconstrained fields.** The hand-edited-intent and selection-hash
    fixtures now name fields that authentication does not itself constrain,
    so they reach the profile.

- **Designated re-review: run on 95ffa70.** The maintainer ran it on
  2026-12-14 against the 18f6643..95ffa70 diff, with read-only in-memory
  probes. Verdict:
  - partly met: R7 (ordering, R10), R8 (R11), R5, R2 and D2-06 (R9, R10),
    and R6 and R4 (R11, R12);
  - sound: tree-path validation, the check 4 root-hash order, the
    tag-derived version, the checksum-parser variants, post-seal tree
    mutation, and generic refusals preceding profile checks.

  It recommended revising before acceptance, with nothing blocking.

  **Maintainer's ruling (2026-12-14) on how to close this round:**

  1. Fix R9 properly. The raw reader gets an explicit inflation and ratio
     budget over every inflated byte it consumes, defined against the
     generic inspector's allowance without changing generic behaviour, plus
     an oversized-zero-suffix fixture.
  2. Fix R10 and R12:
     - share the full checksum-agreement loop, including the `SHA256SUMS`
       self-entry;
     - specify the exact local-input sequence as authentication runs it;
     - make the driver `authenticate_release` then `evaluate_profile`,
       with check 6 inside the evaluator after checks 1 to 5.
  3. For R11 and the table generally, stop predicting exact first-refusal
     codes for unimplemented code. Each row states:
     - the fault;
     - the fixture constraints that make it reach the intended layer;
     - the refusing layer and the refusal class (generic core or profile).

     Exact codes are pinned against the implementation in its tests. A/O
     parity is required where both callers reach the same shared rule.
     General claims about how the generic inspector parses are removed, and
     this ADR's audit summary is corrected.

  Dispositions:

  | Finding | Severity | Disposition |
  |---|---|---|
  | R9: whole-stream inflation by the raw reader had no explicit bound | major | Accepted, per ruling 1. Check 3 gains a bounded-inflation rule. The raw reader counts every inflated byte against a budget equal to the generic inspector's allowance, `min(archive_bytes + members × 1024, max(1, compressed_size) × ratio)`, computed from the same effective limits. It inflates in bounded chunks and refuses before buffering past the budget; generic behaviour is unchanged. Termination now also requires the stream to end at the first 10,240-byte record boundary after the marker, which `git archive` always meets. Fixtures: a large compressed zero suffix, and a budget overrun within the record boundary under narrowed limits. |
  | R10: D8 checksum agreement and the local-input order differed from authentication | minor | Accepted, per ruling 2. D8 step 4 now runs the shared parser and the full agreement loop over every selected asset, including a `SHA256SUMS` self-entry. Step 3 now follows authentication's sequence: sources in sorted order with no aggregate check, then each asset in name order with an immediate aggregate check. Self-entry and competing-fault fixtures added. |
  | R11: several fixture families were unreachable as stated; general parser claims were false | minor | Accepted, per ruling 3. The table now states each row's fault, fixture constraints, refusing layer and class, and checker result. Codes are pinned in the implementation's tests. The constraints are: ordinary members, late placement with a valid successor header, long streams, consistent selected sources, and different-commit archives that keep the commands. Profile-layer rows must assert that authentication accepts the fixture. Terminal `L`/`K`/`x` records are generic-core rows. Short-stream bad CRC32/ISIZE and malformed non-zero trailing data are generic-core rows. Valid concatenated gzip members and trailing zero bytes are profile rows on any stream length; this was corrected after the 14e3633 review (R13). The general parser claims are removed from check 3, and this ADR's audit summary is corrected. |
  | R12: the driver ran configuration authority before the evaluator | minor | Accepted, per ruling 2. The driver is now `authenticate_release` then `evaluate_profile`. Check 6, including the existing digest check, runs inside the evaluator after checks 1 to 5. A fixture pairing a doctored intent with a check 3 fault is added. |

- **Designated re-review: run on 14e3633.** The maintainer ran it on
  2026-12-14 against the 95ffa70..14e3633 diff. Verdict:
  - met: R9, R10 and R12;
  - closed at specification level: D2-06, R2, R5 and R7;
  - partly met, solely because of R13: R11, R4, R6 and R8.

  It recommended revising before acceptance, with one minor finding and
  nothing blocking or major.

  | Finding | Severity | Disposition |
  |---|---|---|
  | R13: short-stream gzip fixtures had the wrong refusing layer | minor | Accepted, applied as Codex amended it. The short-stream row is split. Bad CRC32 or ISIZE, and malformed non-zero data after the trailer, stay generic-core rows where read-ahead meets them. Valid concatenated gzip members and trailing zero bytes go to profile check 3, with the authentication-acceptance precondition, on any stream length. Check 3 now says the generic composition does not enforce exactly one gzip member followed immediately by end of file. The R11 row above is corrected. As Codex noted, the 10,240-byte boundary is now measured from the end of the complete two-block marker. |

- **Designated re-review: run on e8cd6ea.** The maintainer ran it on
  2026-12-14 against the 14e3633..e8cd6ea diff. It found R13 closed and R11,
  R4, R6 and R8 met at specification level, raised no new findings, and
  recommended accepting the drafts at e8cd6ea. Its probes covered only the
  generic inspector's behaviour, not the unimplemented profile.

**Acceptance.** On 2026-12-14 the RS9 maintainer decided D2: this ADR is
accepted as drafted at e8cd6ea. The
[source-tree archive v1alpha1 spec](../specs/rs9-source-tree-archive-v1alpha1.md)
is the accepted contract for the `source-tree-archive.v1alpha1` profile.

**Still to do:**
- implementation, by the implementer role;
- qualification Stage A (pre-publication);
- qualification Stage B (live authentication of the published release, and
  D7 approval).

Until both stages pass, any RS9 output about ESA is information, not
confirmation.

**Decisions D6 to D9, decided on 2026-12-14** by the RS9 maintainer,
exactly as the spec recommended:

- **D6, publishing the `(archive_sha256, commit)` and
  `(tag, tag_object, commit)` mapping.** RS9 publishes a canonical, unsigned
  mapping document on an RS9-owned origin, only after the D7 role has
  approved the exact record. Until then RS9 publishes nothing.
- **D7, the role that confirms intake.** The RS9 maintainer, as attended
  approver, approves the exact release-record and profile-result hashes in a
  reviewed RS9 commit.
- **D8, offline dry-run and prerelease rehearsal.** The offline checker is
  mandatory and ships with the profile. A prerelease rehearsal is optional,
  is ESA's choice, and needs its own admission decision and roster entry.
- **D9, byte preservation in RS9 outputs.** There are no channels for
  v0.1.0. When ESA first declares an adapter, a per-channel rule applies:
  outputs preserve the exact uploaded bytes, or bind any transformation to
  the authenticated archive digest and record it.

## Local Links

- [ADR 0001: Tenant contract v1alpha1](0001-tenant-contract-v1alpha1.md)
- [ADR 0002: GitHub Release ingestion authority](0002-github-release-sole-ingestion-authority.md)
- [ADR 0004: Ingestion core and evidence profiles](0004-ingestion-core-and-evidence-profiles.md)
- [Specification: Source-tree archive v1alpha1](../specs/rs9-source-tree-archive-v1alpha1.md)
- [Specification: Configuration v1alpha1](../specs/rs9-config-v1alpha1.md)
- [Specification: Release record v1alpha1](../specs/rs9-release-record-v1alpha1.md)
- [Specification: Qualification record v1alpha1](../specs/rs9-qualification-record-v1alpha1.md)
