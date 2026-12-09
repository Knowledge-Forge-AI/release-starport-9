# Arch Linux ARM input store v1alpha1

Status: rejected (2026-12-09). Not implemented. Kept as a record of the
decision.

Rejected because RS9 publishes the project's own packages; it does not
distribute third-party binaries. A store, public or private, would make the
project hold and serve Arch Linux ARM binaries (including GPL ones) only to
keep one test lane's inputs byte-exact. The other lanes (x86_64 pacman, apt,
dnf) already provision from live repositories once per run and record what
they installed. The aarch64 lane moves to that model instead; see
`rs9-archarm-live-resolution-v1alpha1.md`.

The rest of this document is the proposal as it stood when it was rejected.

## Problem

For Nebular 0.8.0, the current-generation `pacman-aarch64-linux` lane installs
a pinned Arch Linux ARM root filesystem and the 141 packages of
`PACKAGE-PINS-successor-20261127.json`. `_archarm_support/fetch.py`
downloads each input anonymously from `fl.us.mirror.archlinuxarm.org`. It
allows no redirect and checks the exact length and SHA-256.

Arch Linux ARM keeps no dated archive. When a package is superseded, its
pinned URL starts returning 404 and the lane fails with
`ARCHARM_INPUT_TRANSPORT`. That forced pin refreshes on 2026-11-09, 11-20,
11-26 and 11-27. On 2026-12-09, six rows of the 20261127 profile had
disappeared again, and the same six files returned 404 from
`ca.us.mirror.archlinuxarm.org` as well.

The rootfs pin has the same weakness, and worse consequences. Its URL is
`os/ArchLinuxARM-aarch64-latest.tar.gz`, which upstream replaces in place.
Every profile reuses the single `ROOTFS-PIN.json`, whose digest is fixed in
`origin.ORIGIN_FILES` and checked again by every successor loader. On
2026-12-09 the URL still served the pinned 829,367,415 bytes
(Last-Modified 2026-08-05). If upstream replaces it, no profile can run, and
repinning it means changing an origin identity the code treats as immutable.

Integrity is not the problem. Every input is pinned by length and SHA-256.
The installer runs in a container with `--network none`
(`profiles.py:94`), installs with `pacman -U` from local files only, and
requires signatures (`LocalFileSigLevel = Required`, `scripts.py:41`). The
problem is availability: the project depends on a third party to keep bytes
it has no obligation to keep.

## Decision

The project keeps its own copy of every pinned Arch Linux ARM input that a
gated lane uses. The upstream mirror is read only by the seeding tool, never
by a gated lane.

### Store

- A dedicated public repository, proposed as
  `Knowledge-Forge-AI/rs9-archarm-inputs`, with
  [immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
  turned on before the first release. The repository name is a constant in
  source (`fetch.py`), not a value read from a data file.
- One release for the rootfs, tagged `rootfs-<first 16 hex of its SHA-256>`,
  holding the rootfs and its signature. Every profile shares it, as every
  profile shares `ROOTFS-PIN.json` today.
- One release per package profile, tagged `profile-<profile id>`, holding
  every package and package signature of that profile. For a 141-package
  profile that is 282 assets. GitHub allows 1,000 assets per release.
- Once published, a release's assets and tag cannot be changed.
- Each asset is named by the lowercase hex SHA-256 of its bytes, with no
  extension. Content-derived names avoid GitHub's renaming of characters such
  as `:` in `pango-1:1.58.2-1`. Seeding refuses a profile in which two
  inputs share a digest, because GitHub rejects duplicate asset names. In the
  20261127 profile all 282 digests are distinct.
- Profiles that share package files each store their own copy, at about
  211 MB of packages per profile. Deduplication is not worth a mutable
  index.

### Profile selection and binding

There is no single loader today. `current_archarm_packaging._select_sdk_inputs`
picks the profile from the Nebular version (0.8.0 gives `successor-20261127`,
0.7.1 gives `historical`). `archarm_sdk._real_seams` then maps that name to a
profile module's `load_successor_pins`. This spec keeps that structure:

- Each new profile still needs its own module under `_archarm_support/`, an
  entry in the transition-profile table, and a branch in
  `_select_sdk_inputs`, as the four earlier refreshes did.
- Each store-backed profile gets a binding file,
  `src/rs9/_archarm_support/pins/STORE-<profile id>.json`, schema
  `rs9.archarm-input-store-binding.v1alpha1`. It records:
  - the profile release `tag` and the rootfs release `tag`;
  - `assetCount` and `totalBytes` for each;
  - the SHA-256 of the package pin file and the rootfs pin file it covers;
  - `releaseId` of each release, as provenance only. A lane cannot check it
    without the API, and does not try.
- The profile module pins the binding file's byte count and SHA-256, as it
  already pins its package file.
- `archarm_sdk._real_seams.load_selected` checks the binding after the
  existing `qualified` and digest checks. A store-backed profile without a
  valid binding refuses with `ARCHARM_STORE_UNBOUND`. Nothing falls back to
  the mirror.
- `hosted_custody.builder_identity` names the binding files explicitly, as it
  names pin files. Because that function silently skips missing files
  (`if p.is_file()`), the profile module's own byte and digest check is what
  makes a missing binding fail.
- The pin files keep their schema and bytes. Their `url` fields stay as
  upstream provenance, and the pin validators keep checking them. They are no
  longer fetched on the store path.

The `historical` profile, which Nebular 0.7.1 (`policy_variant="current071"`)
selects, is not store-backed and keeps the mirror path unchanged. Its October
pins have probably decayed already; this has not been checked. Whether to
retire current071 is listed under "Not decided here".

### Fetch

`fetch.py` gains a third URL class, `store`, beside `rootfs` and `package`.
A store URL is built only from the source constant repository, a binding
tag, and a pinned SHA-256:
`https://github.com/<repository>/releases/download/<tag>/<sha256>`. It is
never read from a data file.

The store path reuses the redirect handling the repository already has
(`nebular080_universal_fetch._opener` and `_safe_asset_url`), and the asset
hosts in `github.py`, limited to one redirect:

1. The first request goes to `github.com` with no credentials, cookies or
   proxy.
2. Exactly one redirect is accepted. Its target must be `https`, with no
   userinfo, port or fragment, on `release-assets.githubusercontent.com` or
   `objects.githubusercontent.com`. Anything else refuses with
   `ARCHARM_INPUT_REDIRECT`.
3. The final URL check replaces the current `response.geturl() == url` rule
   with a check against that redirect target.
4. The existing exact `Content-Length`, size limit, deadline and pinned
   SHA-256 checks apply unchanged.

Python's `urllib` copies request headers onto redirects, so header stripping
is enforced in code, not assumed. The store fetcher must never use an
authenticated client such as `rs9.github`. The lane's `GITHUB_TOKEN` must
not reach either host.

The mirror path keeps its no-redirect rule and its tests
(`tests/test_archarm_sdk.py:426-460`, `tests/test_archarm_sdk_harness.py:61-82`).
`origin.NAMESPACE_TRANSFORMS` records that the original qualified fetcher
allowed no redirect; it gains a line saying the store path allows exactly
one, and why.

Allowing one redirect does not weaken integrity, because every byte is still
checked against digests kept in this repository.

### Seeding

Seeding is the only code that reads the upstream mirror. It has to win a race
against upstream, so it runs as soon as a pin set exists, before review and
before the key-free runtime probe. An immutable release for a profile that is
never merged costs nothing.

The tool lives in the store repository and runs there, from
`workflow_dispatch` or by an operator. The workflow's own `GITHUB_TOKEN`
then has `contents: write` on the store and nothing else, so no cross-repository
credential is needed. Its input is a pin file and its expected SHA-256.

1. Validate the pin file with RS9's existing validators. Refuse duplicate
   digests.
2. Download every input with the existing mirror fetcher, which checks
   length and SHA-256.
3. Verify every signature with `gpgv` against the pinned builder key before
   anything is uploaded.
4. If a published release with the target tag exists, adopt it: check its
   asset set and every reported asset digest against the pins, and stop if
   anything differs. Otherwise create a draft, upload all assets, check the
   reported digests, and publish.
5. Write the binding file as output, for an ordinary RS9 pull request.

If step 4 fails before publishing, the draft is deleted. A rerun after a
failure at step 5 adopts the published release instead of colliding with its
immutable tag.

### Bootstrap order

1. **Seed the rootfs now.** It is the input every profile depends on, and it
   is still available. This does not wait for anything else.
2. Generate the next package pin set (a new successor profile), the same way
   as the four earlier refreshes, and seed it the same day.
3. Run the key-free runtime probe and RS9 qualification on it. The probe in
   `theme-forge-packages` still fetches from the mirror. Once upstream moves,
   it cannot be rerun on the same inputs; RS9's own lane can, from the store.
4. Merge the new profile module, its binding file, and the fetcher change
   together, and switch `_select_sdk_inputs` for Nebular 0.8.0 to it.

The 20261127 profile cannot be seeded, because six of its inputs no longer
exist upstream. It and the earlier profiles stay in the repository as
historical records.

## Not decided here

- **License obligations.** Publishing the packages redistributes binaries
  under their upstream licenses, many of them GPL. The mirror currently
  carries the source offer; a copy in our release may need its own, such as
  a source-offer manifest built from each pin row's `licenses` field and the
  matching PKGBUILD sources. This may decide public or private before
  anything else does. If the store must be private, the lane needs a narrow
  read credential, and the fetch design above changes.
- The store repository's final name and who may run seeding.
- Whether Nebular 0.7.1 (`current071`) is retired, refused, or given its own
  store-backed profile.
- The historical `theme-forge-live1` generation stays frozen per ADR 0020 and
  does not use the store.

## Alternatives rejected

- **Refresh pins whenever they decay.** This happened four times in three
  weeks. Each refresh changes qualified inputs and needs requalification.
- **GitHub Actions cache.** Entries are evicted when unused and are scoped by
  branch. It is not a durable record.
- **Commit the inputs to this repository.** About 1 GiB with the rootfs and
  211 MB per further profile. Every clone would carry all of it, and the
  rootfs exceeds GitHub's 100 MB file limit.
- **Container registry (GHCR) blobs.** Also content-addressed and durable,
  but it needs an OCI client or a hand-written registry protocol in the
  lane. A release download is one plain HTTPS request plus one redirect.

## What would make this wrong

- GitHub changes the release-download redirect host often enough that the
  closed host list breaks the lane. Check: the host is unchanged between
  seeding and the next 30 days of gate runs.
- Repository admins can delete a published immutable release. Deletion would
  show up as a 404, never as substituted bytes, but it brings the decay
  problem back. If so, the spec needs a second copy or a deletion guard.
- Anonymous release downloads are throttled enough to fail a lane that makes
  284 requests for about 1 GiB.
- The licensing question has no answer for a public release that the owner
  accepts.
- Upstream replaces the rootfs before step 1 of the bootstrap runs. Then the
  rootfs pin and its origin identity must change first, which this spec does
  not cover.
- A gated lane reaches a mirror some other way. Tests must keep enforcing the
  installer's `--network none` (readback at `profiles.py:194`), `pacman -U`
  only, and `LocalFileSigLevel = Required`.
