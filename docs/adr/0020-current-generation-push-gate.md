# ADR 0020: Current-generation workflow is the push gate

Status: accepted (2026-12-09).

## Context

Two hosted qualification workflows run on every push to `main`:

- `rs9-candidate-tests.yml` runs the historical generation
  `theme-forge-live1` (Stellar Burst 0.6.1, Stellar Loom 0.4.0, Solar Sail
  0.2.1, Nebular Fusion 0.6.1). That generation is declared exact and frozen
  (`"future-releases": "forbidden"`).
- `rs9-current-distribution-tests.yml` runs `theme-forge-current-202610`
  (0.7.0, 0.5.0, 0.3.0, 0.8.0), the releases that are actually distributed.

The historical workflow has not produced a qualified verdict on any recorded
run. On 2026-12-09 (run 48197594133, and main run 47618086818 before it) six
required lanes failed. None of the failures came from a change in this
repository:

| Lane | Cause |
|---|---|
| observe | The live `Knowledge-Forge-AI/homebrew-tap` head moved to the current releases (tap updates of 2026-10-30, 10-31 and 11-08). The live1 fixtures expect tap commit `802e4206`. |
| pacman, pages | `pacman -Sy` on the pinned 2026-10 Arch image pulls from live mirrors, which is a partial upgrade. The `-Syu` correction (`bcd7416`) applies to the current generation only. |
| nix x86_64-linux, aarch64-linux | The Nebular 0.6.1 smoke test hangs. The live1 Nix runtime deliberately omits the Mesa/libglvnd and WebKit settings that the current generation uses. Recorded as known unresolved in `docs/live1-hosted-candidate.md`. |
| deb-arm64 | Intermittent Nebular 0.6.1 smoke-harness exit 1. The retained receipts do not identify the cause. |

Three of these lanes read moving external state (the tap head, the Arch
mirrors and the Ubuntu archive) against frozen expectations. They will keep
failing as that state moves. Repairing them would change the historical
generation, which its own declaration forbids. A permanently red push
workflow also hides real regressions and cannot serve as a merge gate.

The current-generation workflow is not green either. It passed on main
on 2026-11-27 (`6a67df7`) and failed on 2026-12-03 and 2026-12-06. Only
`pacman-aarch64-linux` fails, with `ARCHARM_INPUT_TRANSPORT` in
`pacman-container-environment`; `pages` then reports
`custody-missing:pacman-aarch64-linux`. On 2026-12-09, 6 of the 141
package URLs in `PACKAGE-PINS-successor-20261127.json` returned HTTP 404
from `fl.us.mirror.archlinuxarm.org`:

- `openssl-3-3.5.9-2`
- `openssl-4.1.0-1`
- `libstemmer-3.2.0-1`
- `pango-1:1.58.2-1`
- `webkit2gtk-4.1-2.54.3-1`
- `woff2-1.0.2-7`

Arch Linux ARM keeps no dated archive, so pinned package URLs decay as
packages are superseded. The pins were refreshed on 2026-11-09, 11-20,
11-26 and 11-27 for the same reason. This is one lane with one known
cause, unlike the historical workflow's six lanes, and it is tracked as
its own follow-up below.

## Decision

1. `rs9-current-distribution-tests.yml` is the hosted qualification gate
   for pushes to `main` and for pre-merge dispatch on pull-request branches.
2. `rs9-candidate-tests.yml` keeps `workflow_dispatch` and loses its
   `push` trigger. It stays available for deliberate historical
   re-observation and is not a merge gate.
3. `tests/test_workflow_static.py` enforces both triggers.
4. `collect_candidate.py` and `adopt_candidate.py` are unchanged. They
   accept only `push` runs of the historical workflow on `main`, and so now
   find none and refuse. This is the correct fail-closed outcome, because
   that workflow has never produced a qualified live1 candidate to adopt.

## Consequences

- Pushes to `main` stop producing a guaranteed-red historical run. The
  remaining hosted signal on `main` comes from the current generation.
- Historical live1 adoption is closed unless a later decision reopens it,
  with a reproducible tap reference, pacman snapshot and Nix graphics
  policy for that generation.
- The advisory nix-proot experiments run only when the historical workflow
  is dispatched. ADR 0008's limitations are unchanged.
- The gate stays red until `pacman-aarch64-linux` has reachable inputs.
  Either the Arch ARM package pins are refreshed again, or the pinned
  package bytes move to an owned, immutable store, so that upstream
  supersession can no longer break them. The second needs its own
  decision. (Resolved: see Update below.)
- Independent diagnostic defects remain open and are tracked separately:
  - D-Bus decomposition stages that pass are labelled
    `proot-launch-failed` (`nix_proot_dbus_probe.py`).
  - The outer smoke timeout is shorter than the harness default, so the
    first attempt's run record is lost (`application_smoke_diagnostic.py`).
  - A missing `run.json` discards the available receipt summary.
  - Pacman receipts overwrite gates that had passed when client
    provisioning throws.

This decision would be wrong if any of the following held:

- some consumer depends on a push-triggered live1 run as evidence (search:
  `WORKFLOW = "rs9-candidate-tests.yml"`);
- the current-generation workflow does not exercise a lane that only the
  historical workflow covers and that the current releases still need;
- the current workflow is red on `main` for reasons other than the Arch
  ARM pin decay recorded above.

In any of those cases, restore the push trigger and repair the historical
lanes instead.

## Update (2026-12-09)

The pin decay above is resolved by neither of the two options considered
here:
- The owned store was rejected
  (`docs/specs/rs9-archarm-input-store-v1alpha1.md`), because RS9 does not
  redistribute third-party binaries.
- The aarch64 lane now resolves Arch Linux ARM inputs live, once per run.
  It verifies every package against the pinned builder key and the
  database digest
  (`docs/specs/rs9-archarm-live-resolution-v1alpha1.md`, #119 and
  #120–#124).

The current-generation workflow then passed every job on `main`:
- run 48374486753 (#122);
- run 48396274758 (#124).

That second run also published the first live resolution record: 219
packages, 274 MiB.

So the gate is green when this decision takes effect. One known
intermittent failure remains. Twice, `deb-amd64` failed provisioning its
container: `apt` exited 100 with identical output. That failure skips
`pacman-aarch64-linux`, which runs only on attempt 1 of a push to `main`.
#124 classifies the apt output, so the next occurrence names its cause.

The third falsifier above now reads: the current workflow is red on `main`
for reasons other than a cause recorded in this ADR or its update.

