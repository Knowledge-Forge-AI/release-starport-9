"""Live Arch Linux ARM resolution profile (spec rs9-archarm-live-resolution-v1alpha1).

No third-party package or rootfs digest is pinned here. The pinned builder key
is the root of trust: the host verifies the rootfs and every package signature
against it. The unsigned sync databases are trusted only to choose versions,
bounded by ``DATABASE_FRESHNESS_FLOOR``.

This module is pure: parsing and URL construction only. Side effects live in
``fetch`` (downloads) and ``rs9.archarm_sdk`` (orchestration).
"""
from __future__ import annotations

import base64
import binascii
import re
import tarfile
from types import MappingProxyType
from urllib.parse import quote

from rs9._archarm_support.refusal import SdkRefusal, require

PROFILE = "live"
MODULE_NATIVE_QUALIFIED = False

# Root of trust (moved here from origin.ORIGIN_FILES / pins.REAL_EXPECT).
CERT_NAME = "archlinuxarm-builder-public.gpg"
PUBLIC_KEY_BYTES = 3857
PUBLIC_KEY_SHA256 = "4e4202772328674af68f90f675e077d192337fc8ced15cddcd35875a9de5b5f9"
FINGERPRINT = "68B3537F39A313B3E574D06777193F152BDBE6A6"

ROOT_NAMES = ("fakeroot", "python", "nodejs-lts-jod", "gtk3", "webkit2gtk-4.1",
              "xorg-server-xvfb")

MIRROR = "https://fl.us.mirror.archlinuxarm.org"
ROOTFS_URL = MIRROR + "/os/ArchLinuxARM-aarch64-latest.tar.gz"
REPOSITORIES = ("core", "extra", "alarm")
ARCHITECTURES = ("aarch64", "any")

# Raised deliberately, never automatically. 2026-11-27T00:00:00Z, the date of
# the last profile that qualified from exact pins.
DATABASE_FRESHNESS_FLOOR = 1795737600

# Never upgraded in the SDK container: kernel, firmware and boot packages are
# irrelevant to a build/test userland, are the largest files in the
# repositories, and their install hooks (mkinitcpio) cannot run in a container.
IGNORED_PACKAGES = ("linux-aarch64", "linux-aarch64-*", "linux-firmware", "linux-firmware-*",
                    "mkinitcpio", "mkinitcpio-*", "uboot-*", "raspberrypi-*",
                    "firmware-raspberrypi")

# Upgrade hooks that cannot run in a container, disabled for the install
# transaction only. Each name is a hook file under /usr/share/libalpm/hooks;
# a same-named /etc/pacman.d/hooks entry linked to /dev/null disables it.
# 10-openssh-mark-sshd-for-restart.hook runs `systemctl --runtime
# set-property sshd.service`, which needs systemd as PID 1.
MASKED_HOOKS = ("10-openssh-mark-sshd-for-restart.hook",)
HOOK_NAME_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,127}\.hook")

# The host download path keeps the existing per-package cap.
MAX_LIVE_PACKAGE_FILE_BYTES = 64 * 1024 * 1024

# Provisional bounds; the first live run reports the observed values.
MAX_LIVE_PACKAGES = 512
MAX_LIVE_PACKAGE_BYTES = 1024 * 1024 * 1024
MAX_DATABASE_BYTES = 64 * 1024 * 1024
MAX_DATABASE_MEMBERS = 200_000
MAX_DESC_BYTES = 256 * 1024
MAX_PLAN_BYTES = 256 * 1024
MAX_ROOTFS_MEMBERS = 200_000
MAX_ROOTFS_DECLARED_BYTES = 8 * 1024 * 1024 * 1024
LIVE_DOWNLOAD_SECONDS = 3600
PLANNER_SECONDS = 600
INSTALLER_SECONDS = 2700

NAME_RE = re.compile(r"[a-z0-9@_+][a-z0-9@._+-]{0,99}")
VERSION_RE = re.compile(r"(?:[0-9]{1,6}:)?[A-Za-z0-9._+~]{1,80}-[0-9]{1,6}(?:\.[0-9]{1,6})?")
FILENAME_RE = re.compile(r"[A-Za-z0-9@._+:~-]{1,200}\.pkg\.tar\.xz")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,8192}={0,2}")
MAX_SIGNATURE_BYTES = 4096

LEASE_SCHEMA = "rs9.archarm-sdk-lease.v2"
INSTALL_FLAGS = MappingProxyType({
    "inputs": "installerInputsVisible", "keyring": "publicKeyringReady",
    "pacman": "pacmanSignedInstall", "result": "installedResultMatchesPlan",
    "hooks": "hookStateMatchesInputs", "ptpcaps": "ptpHelperFileCapsSetInInstaller",
    "account": "guestAccountCreated", "done": "installerCompleted"})
FLAG_KEYS = ("nativeArmHost", "nativeArmEngine", "rootfsSignatureVerified",
             "rootfsHeadersSafe", "databasesFresh", "baseImageImported",
             "plannerHostConfigVerified", "planBounded", "plannerRemoved",
             "packageDigestsMatchDatabase", "packageSignaturesVerified",
             "installerHostConfigVerified", *INSTALL_FLAGS.values(),
             "sdkImageCommitted", "installerRemoved")
COUNT_KEYS = ("packagesPlanned", "packageBytesPlanned", "packagesDownloaded",
              "packageSignaturesVerified")

PLAN_PREFIX = "RSP"
PLAN_STAGES = ("sync", "plan", "done")
PLAN_FAILURES = ("identity", "inputs", "sync", "plan")
PLAN_TARGET = "/run/rs9-plan"


def database_url(repository):
    require(repository in REPOSITORIES, "LIVE_REPOSITORY")
    return f"{MIRROR}/aarch64/{repository}/{repository}.db"


def package_url(repository, filename):
    require(repository in REPOSITORIES and isinstance(filename, str)
            and FILENAME_RE.fullmatch(filename) is not None, "LIVE_PACKAGE")
    return f"{MIRROR}/aarch64/{repository}/{quote(filename, safe='@._+~-')}"


def _fields(text):
    fields, key, values = {}, None, None
    for line in text.split("\n"):
        if key is None:
            if line == "":
                continue
            require(len(line) > 2 and line.startswith("%") and line.endswith("%"), "LIVE_DATABASE")
            key = line[1:-1]
            require(key not in fields, "LIVE_DATABASE")
            values = []
        elif line == "":
            fields[key] = values
            key = None
        else:
            values.append(line)
    if key is not None:
        fields[key] = values
    return fields


def _one(fields, key):
    values = fields.get(key)
    require(isinstance(values, list) and len(values) == 1, "LIVE_DATABASE")
    return values[0]


def _entry(repository, text):
    fields = _fields(text)
    name, version, arch = _one(fields, "NAME"), _one(fields, "VERSION"), _one(fields, "ARCH")
    filename, sha256 = _one(fields, "FILENAME"), _one(fields, "SHA256SUM")
    csize, builddate, pgpsig = _one(fields, "CSIZE"), _one(fields, "BUILDDATE"), _one(fields, "PGPSIG")
    require(NAME_RE.fullmatch(name) is not None and VERSION_RE.fullmatch(version) is not None
            and arch in ARCHITECTURES, "LIVE_DATABASE")
    require(filename == f"{name}-{version}-{arch}.pkg.tar.xz"
            and FILENAME_RE.fullmatch(filename) is not None, "LIVE_DATABASE")
    require(HEX64_RE.fullmatch(sha256) is not None, "LIVE_DATABASE")
    require(csize.isdigit() and len(csize) <= 12 and int(csize) > 0, "LIVE_DATABASE")
    require(builddate.isdigit() and len(builddate) <= 12, "LIVE_DATABASE")
    require(_B64_RE.fullmatch(pgpsig) is not None, "LIVE_DATABASE")
    removes = []
    for key in ("REPLACES", "CONFLICTS"):
        for value in fields.get(key, []):
            target = re.split(r"[<>=]", value, maxsplit=1)[0]
            require(NAME_RE.fullmatch(target) is not None, "LIVE_DATABASE")
            removes.append(target)
    return MappingProxyType({"repository": repository, "name": name, "version": version,
                             "architecture": arch, "filename": filename, "sha256": sha256,
                             "bytes": int(csize), "buildDate": int(builddate), "pgpsig": pgpsig,
                             "removes": tuple(sorted(set(removes)))})


def parse_database(path, repository):
    """Bounded parse of one sync database.

    Returns (entries by filename, newest build date, skipped entry count). An
    entry outside the closed field rules is skipped, not fatal: a plan line
    naming it then fails to match. Archive-level damage refuses.
    """
    require(repository in REPOSITORIES, "LIVE_REPOSITORY")
    entries, names, newest, members, skipped = {}, set(), 0, 0, 0
    try:
        with tarfile.open(path, "r:*") as archive:
            for member in archive:
                members += 1
                require(members <= MAX_DATABASE_MEMBERS, "LIVE_DATABASE")
                if member.isdir():
                    continue
                require(member.isfile() and 0 <= member.size <= MAX_DESC_BYTES, "LIVE_DATABASE")
                parts = member.name.split("/")
                require(len(parts) == 2 and parts[0] and parts[1] in ("desc", "files", "depends"),
                        "LIVE_DATABASE")
                if parts[1] != "desc":
                    continue
                raw = archive.extractfile(member).read(MAX_DESC_BYTES + 1)
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise SdkRefusal("LIVE_DATABASE") from None
                try:
                    entry = _entry(repository, text)
                except SdkRefusal:
                    skipped += 1
                    continue
                require(entry["filename"] not in entries and entry["name"] not in names,
                        "LIVE_DATABASE")
                entries[entry["filename"]] = entry
                names.add(entry["name"])
                newest = max(newest, entry["buildDate"])
    except SdkRefusal:
        raise
    except (OSError, tarfile.TarError, EOFError):
        raise SdkRefusal("LIVE_DATABASE") from None
    require(entries and skipped <= len(entries) // 10, "LIVE_DATABASE")
    return entries, newest, skipped


def check_fresh(newest):
    require(type(newest) is int and newest >= DATABASE_FRESHNESS_FLOOR, "LIVE_DATABASE_STALE")


def decode_signature(entry):
    try:
        raw = base64.b64decode(entry["pgpsig"], validate=True)
    except (binascii.Error, ValueError):
        raise SdkRefusal("LIVE_SIGNATURE") from None
    require(0 < len(raw) <= MAX_SIGNATURE_BYTES, "LIVE_SIGNATURE")
    return raw


def parse_plan(output, databases):
    """Parse untrusted planner stdout into ordered database entries.

    ``databases`` maps repository -> {filename: entry}. Every plan line must
    name a database entry exactly; nothing else is accepted.
    """
    require(isinstance(output, bytes) and len(output) <= MAX_PLAN_BYTES, "LIVE_PLAN")
    try:
        text = output.decode("ascii", "strict")
    except UnicodeDecodeError:
        raise SdkRefusal("LIVE_PLAN") from None
    require(text.endswith("\n"), "LIVE_PLAN")
    stages, failure, plan, seen = [], None, [], set()
    for line in text[:-1].split("\n"):
        parts = line.split(" ")
        require(failure is None and parts[0] == PLAN_PREFIX and len(parts) >= 2, "LIVE_PLAN")
        if parts[1] == "fail":
            require(len(parts) == 3 and parts[2] in PLAN_FAILURES, "LIVE_PLAN")
            failure = parts[2]
        elif parts[1] == "pkg":
            require(stages == ["sync"] and len(parts) == 7, "LIVE_PLAN")
            repository, name, version, arch, filename = parts[2:]
            require(repository in REPOSITORIES, "LIVE_PLAN")
            entry = databases[repository].get(filename)
            require(entry is not None and entry["name"] == name and entry["version"] == version
                    and entry["architecture"] == arch and name not in seen, "LIVE_PLAN")
            require(entry["bytes"] <= MAX_LIVE_PACKAGE_FILE_BYTES, "LIVE_PLAN_LIMIT")
            seen.add(name)
            plan.append(entry)
            require(len(plan) <= MAX_LIVE_PACKAGES, "LIVE_PLAN_LIMIT")
        else:
            require(len(parts) == 2 and len(stages) < len(PLAN_STAGES)
                    and parts[1] == PLAN_STAGES[len(stages)], "LIVE_PLAN")
            stages.append(parts[1])
    if failure is not None:
        raise SdkRefusal("PLAN_" + failure.upper())
    require(tuple(stages) == PLAN_STAGES and plan, "LIVE_PLAN")
    require(sum(e["bytes"] for e in plan) <= MAX_LIVE_PACKAGE_BYTES, "LIVE_PLAN_LIMIT")
    return plan


def allowed_removals(plan):
    """Names a planned package may remove: its REPLACES/CONFLICTS, minus planned names."""
    planned = {entry["name"] for entry in plan}
    return sorted({name for entry in plan for name in entry["removes"]} - planned)


PLANNER_PACMAN_CONF = f"""[options]
RootDir = /
DBPath = /var/lib/pacman/
CacheDir = /var/cache/pacman/pkg/
LogFile = /dev/null
Architecture = aarch64
IgnorePkg = {chr(32).join(IGNORED_PACKAGES)}
# The planner verifies nothing: it only chooses versions. The host verifies
# every package signature against the pinned key, and the offline installer
# requires signatures again.
SigLevel = Never

[core]
Server = {MIRROR}/$arch/$repo

[extra]
Server = {MIRROR}/$arch/$repo

[alarm]
Server = {MIRROR}/$arch/$repo
"""

_PLAN_TEMPLATE = r'''set -euo pipefail
exec 3>&1 >/dev/null 2>&1
umask 022
export LANG=C LC_ALL=C PATH=/usr/bin:/bin HOME=/root
P=@PLAN@
mark() { printf 'RSP %s\n' "$1" >&3; }
fail() { printf 'RSP fail %s\n' "$1" >&3; exit 1; }
test "$(id -u)" = 0 || fail identity
test "$(uname -m)" = aarch64 || fail identity
test -f "$P/pacman.conf" || fail inputs
for r in core extra alarm; do test -f "$P/sync/$r.db" || fail inputs; done
rm -rf /var/lib/pacman/sync || fail sync
mkdir -p /var/lib/pacman/sync || fail sync
cp "$P/sync/core.db" "$P/sync/extra.db" "$P/sync/alarm.db" /var/lib/pacman/sync/ || fail sync
mark sync
pacman --config "$P/pacman.conf" -Su --needed --noconfirm --print --print-format 'RSP pkg %r %n %v %a %f' @ROOTS@ > /tmp/rs9-plan 2>/tmp/rs9-plan.err || fail plan
# Status lines pacman may print are dropped; only exact plan lines leave.
grep '^RSP pkg ' /tmp/rs9-plan >&3 || fail plan
mark plan
mark done
'''


def planner_cmd():
    text = _PLAN_TEMPLATE.replace("@PLAN@", PLAN_TARGET).replace("@ROOTS@", " ".join(ROOT_NAMES))
    require(re.search(r"@[A-Z]+@", text) is None, "PLAN_SCRIPT")
    return ("/usr/bin/bash", "-c", text)
