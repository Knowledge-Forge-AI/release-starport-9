# Arch Linux ARM live resolution v1alpha1

Status: implemented (2026-12-09), not yet run on a native host. Reviewed
once before implementation (findings folded in below). The first live run
is the qualification; "What would make this wrong" lists what it must show. Replaces the rejected
`rs9-archarm-input-store-v1alpha1.md`. Follows up on the pin decay recorded in
ADR 0020, which is on branch `claude/gate-on-current-distribution` and should
merge first.

## Problem

RS9 publishes the project's own packages. The current-generation
`pacman-aarch64-linux` lane builds and tests the aarch64 Arch Linux ARM
package inside a container. Today that container is assembled from a pinned
rootfs tarball and the 141 exact packages of
`PACKAGE-PINS-successor-20261127.json`, downloaded on the host from
`fl.us.mirror.archlinuxarm.org`, verified, and installed with
`--network none`.

Arch Linux ARM keeps no dated archive. Superseded packages return 404, so
the pins decay. They were refreshed on 2026-11-09, 11-20, 11-26 and 11-27.
On 2026-12-09 six rows had disappeared again, and the lane fails with
`ARCHARM_INPUT_TRANSPORT`. The rootfs URL, `ArchLinuxARM-aarch64-latest.tar.gz`,
is replaced in place upstream and will decay the same way.

The x86_64 lanes avoid this differently. `hosted_native.provision` pins only
a base image digest, and `hosted_deb.provision_image` then upgrades it from
the live repositories once per run (`pacman -Syu` for the current
generation), commits the result, and tests offline. The aarch64 lane pins
every third-party package, and that is what decays.

## Facts this design rests on

Checked on 2026-12-09 against `fl.us.mirror.archlinuxarm.org/aarch64/`:

- `core.db`, `extra.db` and `alarm.db` have **no** detached signatures
  (`*.db.sig` returns 404). The databases cannot be verified, and pacman's
  `DatabaseRequired` would fail every run.
- Every package entry in the databases carries `%SHA256SUM%` and an embedded
  `%PGPSIG%`: 13,647 entries across the three databases, none without a
  signature. Every one names the pinned builder key as issuer (by full
  fingerprint `68B3537F…E6A6`, or for 44 entries by its key ID
  `77193F152BDBE6A6` only).
- The mechanism works end to end: for `openssl-3-3.5.10-1`, the downloaded
  file matched the database's `%SHA256SUM%`, and its decoded `%PGPSIG%`
  verified with gpg (GOODSIG and VALIDSIG by the pinned fingerprint) against
  a keyring holding only the pinned key.
- The pinned rootfs URL still serves the pinned 829,367,415 bytes
  (Last-Modified 2026-08-05).

## Decision

The aarch64 lane resolves its third-party inputs from the live Arch Linux ARM
repositories once per run. The host downloads and verifies every file, as it
does today. No container is given network access at any point.

Exact third-party pins stop being a qualification input for the current
generation. The project does not store or serve third-party binaries.

### Trust model

- **Root of trust:** the pinned builder key (`archlinuxarm-builder-public.gpg`,
  its byte count, SHA-256 and fingerprint). It moves out of `origin.py` and
  `pins.REAL_EXPECT` into a new `_archarm_support/live.py`, which also holds
  the root package names and the source constants below.
- **Every package and the rootfs** must carry a valid signature by that key,
  checked on the host with `gpgv` and the existing `check_gpg_status` rules
  (exactly one GOODSIG and one VALIDSIG by the pinned fingerprint). Packages
  are checked again inside the installer by pacman (`LocalFileSigLevel =
  Required`), as today.
- **The sync databases are unsigned.** They are trusted only for choosing
  versions, over HTTPS from one fixed mirror. A dishonest or stale mirror can
  pick older validly signed packages, or withhold updates. It cannot
  substitute bytes. Two guards limit rollback:
  - a source constant `DATABASE_FRESHNESS_FLOOR` (a UTC timestamp). The
    newest `%BUILDDATE%` in each database must be at or after it. The floor
    is raised deliberately, never automatically;
  - the receipt records each database's SHA-256 and newest build date, so a
    regression is visible across runs.

### Sequence

1. **Host checks**, unchanged: docker, gpgv, `uname` reports
   `Linux aarch64`, the engine reports `linux/arm64`.
2. **Rootfs**, on the host:
   - Download `os/ArchLinuxARM-aarch64-latest.tar.gz` and its `.sig` with a
     new unpinned fetch function in `fetch.py`. It keeps the existing rules
     (anonymous, no proxy, no redirect, fixed URL class, exact
     `Content-Length`, deadline). It takes no expected SHA-256 and returns the
     observed length and SHA-256. The size is bounded by `MAX_ROOTFS_BYTES`.
   - Verify the signature with `gpgv`. If verification fails, download the
     tarball and signature pair once more, since upstream may have replaced
     the tarball between the two requests. Fail on a second failure.
   - Inspect the tar headers with fixed source bounds instead of pin values:
     `MAX_ROOTFS_MEMBERS` and `MAX_ROOTFS_DECLARED_BYTES` replace
     `pin["members"]` and `pin["declaredBytes"]` (`rootfs.py:61,72`).
     Members whose names contain a backslash are allowed only as regular
     files. Set-id members are allowed only as regular files or directories
     (upstream ships set-gid directories such as `var/log/journal`), never as
     links. Both are recorded, not compared with a pinned list.
     The other safety rules stay (no absolute paths, no `..`, no duplicates,
     no special files, no links escaping the root).
   - `docker import` as today.
3. **Databases**, on the host: download `core.db`, `extra.db` and `alarm.db`
   with the unpinned fetch function under fixed size bounds. Parse each
   entry's `%FILENAME%`, `%NAME%`, `%VERSION%`, `%ARCH%`, `%CSIZE%`,
   `%SHA256SUM%`, `%PGPSIG%`, `%BUILDDATE%`, `%REPLACES%` and `%CONFLICTS%`
   with a bounded parser. An entry outside the field rules is skipped and
   counted, so it can never be planned; more than one in ten skipped
   refuses. Check the freshness floor.
4. **Plan**, in a new offline `planner` role:
   - Created from the imported rootfs image with `--network none`, like every
     other role, and no capabilities. The host-fetched databases and its
     config are bind-mounted read-only at `/run/rs9-plan`.
   - It copies the databases into its own disposable sync directory and runs
     `pacman -Su --needed --noconfirm --print` with the root package set,
     printing repository, name, version, architecture and filename per
     package. Its config lists the three repositories with
     `SigLevel = Never`: with `--print` pacman resolves the full upgrade and
     its dependencies, and downloads, verifies and installs nothing.
     Verification belongs to the host and the installer.
   - Its config ignores kernel, firmware and boot packages (`IgnorePkg`:
     `linux-aarch64*`, `linux-firmware*`, `mkinitcpio*`, `uboot-*`,
     `raspberrypi-*`, `firmware-raspberrypi`). They are irrelevant to a
     build and test userland, they are the largest files in the repositories
     (up to 172 MiB, above the per-package download cap), and their install
     hooks cannot run in a container.
   - Its stdout is the plan, under fixed line-count and byte bounds, read as
     untrusted output. Every line must name a database entry exactly (same
     repository, filename, name, version and architecture).
5. **Download**, on the host: for each plan line, look the filename up in the
   parsed database of the named repository (refuse if absent), build its URL
   from the fixed mirror, repository and filename, and download it with the
   existing digest-checking fetch, using the database's `%CSIZE%` and
   `%SHA256SUM%` as the expected length and digest. A planned package above
   the existing 64 MiB per-package cap refuses before any download. Decode `%PGPSIG%` to a detached `.sig` file and verify it
   with `gpgv`. Bound the package count and total bytes with
   `MAX_LIVE_PACKAGES = 512` and `MAX_LIVE_PACKAGE_BYTES = 1 GiB`. Those are
   provisional; the first live run reports actual values.
6. **Install**, in the existing offline installer: stage the verified files
   and signatures and run `pacman -U --ask 4` on all of them in one
   transaction. `--ask 4` answers "remove conflicting package?" with yes,
   which a renamed or split package needs (`-Su --print` lists only
   additions). Its `pacman.conf` still lists no repositories. The `inputs`
   stage checks the count of staged files against the plan instead of
   `PACKAGE_COUNT`. The result stage then checks that every package that
   disappeared is named in the `%REPLACES%` or `%CONFLICTS%` of a planned
   package (`removals.txt`, written by the host).
7. **Hooks, ptpcaps, account, done**, then commit and remove the installer,
   as today.
8. **Clean the image** before commit: remove the rootfs's own sync databases
   (`/var/lib/pacman/sync/*.db`) and empty the package cache. The rootfs's
   own `/etc/pacman.conf` and mirror list still name repositories, so the
   image could reach them if given a network. Isolation therefore rests on
   `--network none` for every role and the existing
   `NetworkMode == "none"` readback (`profiles.py:94,194`). That readback is
   the invariant.
9. **Builder, repository and client roles**, unchanged.

The planner run has its own deadline (`PLANNER_SECONDS`, 600) and the
installer run its own (`INSTALLER_SECONDS`, 2700), replacing today's
1800-second installer start timeout. Host downloads keep their per-file
deadlines and gain an overall `LIVE_DOWNLOAD_SECONDS`; they do not count
against the container deadlines.

### Installer changes

- Retired, because a full upgrade changes the base set by design: the
  no-base-upgrade check (`_NO_UPGRADE_VERIFY`, the `delta` stage, and the
  `noBasePackageUpgrades` pin field); the OpenSSL transition branch
  (`_OPENSSL_INVENTORY_FUNCTIONS`, which requires exactly 141 packages and
  specific OpenSSL versions); and `_TRANSITION_PIN_DIGESTS`.
- Replaced by result checks: every root package (`fakeroot`, `python`,
  `nodejs-lts-jod`, `gtk3`, `webkit2gtk-4.1`, `xorg-server-xvfb`) is
  installed, every planned package is installed at the planned version, and
  `pacman -Qk` finds no missing files for the root packages.
- The `hooks` and `ptpcaps` stages hard-code versioned paths and an exact
  `getcap` string (`scripts.py:103-118`). Under live resolution these become
  points that can break when upstream changes. They stay as they are, so a
  change fails loudly, and are listed below as accepted break points.
- New stage set: `inputs`, `keyring`, `pacman`, `result`, `hooks`,
  `ptpcaps`, `account`, `done`. New failure code: `result`. The planner has
  its own tokens (`sync`, `plan`, `done`) and failure codes (`identity`,
  `inputs`, `sync`, `plan`).

### Lease and environment records

- The lease becomes `rs9.archarm-sdk-lease.v2`.
  - `digests` becomes `resolution`: the rootfs bytes, SHA-256, signature
    SHA-256, signature time and observed header counts; each database's
    bytes, SHA-256, entry count and newest build date; the freshness floor;
    and every planned package's repository, name, version, architecture,
    filename, bytes, SHA-256 and build date. The installed inventory is not
    extracted from the container; the installer proves every planned
    package is installed at its planned version, and the base comes from
    the recorded rootfs.
  - `pinsMatchQualifiedOrigin` is removed.
  - Flags (`live.FLAG_KEYS`): `nativeArmHost`, `nativeArmEngine`,
    `rootfsSignatureVerified`, `rootfsHeadersSafe`, `databasesFresh`,
    `baseImageImported`, `plannerHostConfigVerified`, `planBounded`,
    `plannerRemoved`, `packageDigestsMatchDatabase`,
    `packageSignaturesVerified`, `installerHostConfigVerified`, one per
    installer stage, `sdkImageCommitted` and `installerRemoved`. The
    pin-only flags `packageDeltaExact` and `inputsReverified` are gone.
  - Counts: `packagesPlanned`, `packageBytesPlanned`, `packagesDownloaded`,
    `packageSignaturesVerified`. `packagesPinned` and `packageBytesPinned`
    are removed.
- `_validate_lease` stops comparing digests with `qualified_inputs`. It
  requires a well-formed `resolution`, every flag true, and the existing
  identity, state and assertion checks.
- The producer environment record (`rs9.current-archarm-environment`)
  replaces `qualified_inputs` with `resolved_inputs`: the live policy (trust
  root fingerprint and key digest, mirror, freshness floor,
  `third_party_pins: false`) plus `resolution_sha256`, the digest of the
  lease's `resolution`. Only these modules and their tests read either
  field.
- The full plan, with every downloaded package's name, version,
  architecture, size and SHA-256, and the allowed removals go into the
  lease records, which the lane's receipt binds by digest. The producer
  also publishes them as `objects/lane-work/archarm-live-resolution.json`
  (schema `rs9.archarm-live-resolution.v1alpha1`). It holds the lease's
  `profile`, `counts` and `resolution`, together with `resolution_sha256`
  and `sdk_records_sha256`. A reader checks
  `digest(canonical(resolution))` against the receipt's
  `resolved_inputs.resolution_sha256`. The file is written only once the
  lease has been validated, so a refused acquisition publishes none.

### Desktop cache handling

The 20261127 profile excludes `usr/share/applications/intent.cache` from the
client's install/remove inventory comparison. desktop-file-utils 0.29 creates
that file in its removal hook. The exclusion is selected by the profile's pin
digest (`archarm_sdk.py:1080-1087`), so removing pins would silently turn it
off and the inventory gate would fail.

The aarch64 lane adopts the x86_64 rule instead (`hosted_deb.py:975-983`):
run `update-desktop-database /usr/share/applications` during client
configuration, before the strict baseline. Install and remove must then
restore the cache's bytes. That is stronger than an exclusion and does not
depend on a package version. The digest-keyed exclusion stays in place for
the historical pinned path; it never applies on the live path, because a
live lease never reports qualified pins.

### Profile selection

`_select_sdk_inputs` stops choosing pins by Nebular version. It still
refuses unless exactly one Nebular capture is present, and it refuses any
version it does not know. Both known versions use the live profile:

- Nebular 0.8.0 moves from `successor-20261127` to live.
- Nebular 0.7.1 (`policy_variant="current071"`) moves from the October
  historical pins to live as well. Those pins have probably decayed already
  (not checked), so this route is likely broken today.

### What happens to the pin files

The pin files, successor modules and `origin.py` stay in the repository as
the record of how earlier runs qualified. The pinned acquisition path stays
in `archarm_sdk` unchanged and remains loadable by name, but
`_select_sdk_inputs` no longer selects it, so the current generation does
not load the pins. The live installer script takes its root names from
`live.py`; the pinned scripts render byte-identically to before.

- `hosted_custody.builder_identity` stops listing the six package and rootfs
  pin files for the current generation and keeps the builder key. That
  changes the current-generation builder identity, so
  `tests/test_own_repository_admission.py:900-912` changes in the same
  commit.
- Tests that assert exact pins (`test_archarm_successor_pins.py`,
  `test_archarm_openssl_transition.py`,
  `test_archarm_successor_intent_cache.py`, the profile-selection and origin
  tests in `test_archarm_sdk.py`) are kept, as tests of the historical path.
  `tests/test_archarm_live.py` covers the live path.
- The historical generation `theme-forge-live1` is frozen by ADR 0020 and is
  not changed.

## Consequences

- The lane no longer depends on files that upstream deletes. It does depend
  on the mirror being up during the run, as the x86_64 lanes do.
- A broken upstream update can turn the lane red with no change in this
  repository. Users would hit that failure too, so it is useful signal, and
  the receipt records exactly which versions were involved.
- An old aarch64 build cannot be rebuilt later from the same inputs. The
  receipt still says exactly what they were.
- The project holds no third-party binaries and has no redistribution
  obligations.
- Version selection trusts an unsigned database over HTTPS, bounded by the
  freshness floor. Byte integrity still rests on the pinned key.

## Accepted break points

These can fail when upstream changes. Each failure is a deliberate source
edit, not a pin refresh:

- a root package is renamed or dropped. `nodejs-lts-jod` is tied to one
  Node LTS line;
- the versioned paths in the `hooks` stage, and the exact `getcap` string in
  the `ptpcaps` stage;
- `DATABASE_FRESHNESS_FLOOR`, which must be raised by hand to tighten the
  rollback guard;
- the `IgnorePkg` list, if upstream renames kernel, firmware or boot
  packages;
- `live.MASKED_HOOKS`, the upgrade hooks the installer disables for its
  transaction because they need systemd as PID 1. The first native run
  (2026-12-09) found one: openssh's
  `10-openssh-mark-sshd-for-restart.hook`, which runs
  `systemctl --runtime set-property sshd.service`. A new hook of this kind
  makes the transaction print an error, and the installer's excerpt names
  it;
- a planned package above the 64 MiB per-package cap.

## What would make this wrong

- **Arch Linux ARM starts signing with another key**, for example after a
  key rotation. On 2026-12-09 every database entry named the pinned key, but
  the host check would refuse anything else. Trusting a new key, or the full
  keyring package, is a change to the trust root and needs its own review.
- **`pacman -Su --print` with read-only databases does not produce a
  complete, installable plan**, for example because it needs to write a
  lock or cache file, or because the `-U` transaction resolves differently
  from the plan. Check: the installer's result stage passes on the first
  run (every planned package installed at its planned version, and nothing
  removed that a planned package does not replace or conflict with).
- **A full upgrade of the old rootfs fails offline**, for example because a
  keyring or systemd migration needs something the restricted installer does
  not provide. The installer's failure codes would name the step.
- **The mirror is caught mid-sync** and its databases name files not yet
  present. That fails one run. If it happens often, the lane needs a retry,
  not a pin.
- **The project needs to prove the package works against one fixed
  dependency set**, not against current Arch Linux ARM. Then this spec is the
  wrong approach.
