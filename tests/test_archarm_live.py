"""Live Arch Linux ARM resolution (spec rs9-archarm-live-resolution-v1alpha1).

Pure tests: synthetic sync databases, a fake fetcher and the fake Docker engine
from ``test_archarm_sdk_harness``. No network, processes or real signatures.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from rs9 import archarm_sdk
from rs9._archarm_support import live
from rs9._archarm_support.fetch import AnonymousFetcher
from rs9._archarm_support.profiles import planner_binds, profile_for
from rs9._archarm_support.refusal import SdkRefusal
from rs9._archarm_support.rootfs import check_file, inspect_members_live
from rs9._archarm_support.scripts import LIVE_INSTALL_STAGES, render_install_script

from tests.test_archarm_sdk_harness import (CONTEXT, NONCE, ROLE_LABEL, FakeEngine, Harness,
                                            install_tokens, sha)

FRESH = live.DATABASE_FRESHNESS_FLOOR + 86400
SIGNATURE = b"\x89\x02\x33" + b"s" * 60


def desc(name, version, arch, body, builddate=FRESH, filename=None, sig=SIGNATURE, csize=None,
         conflicts=None):
    filename = filename or f"{name}-{version}-{arch}.pkg.tar.xz"
    fields = {"FILENAME": filename, "NAME": name, "VERSION": version, "ARCH": arch,
              "CSIZE": str(csize or len(body)), "SHA256SUM": sha(body), "BUILDDATE": str(builddate),
              "PGPSIG": base64.b64encode(sig).decode(), "LICENSE": "MIT\nGPL-2.0-only"}
    if conflicts:
        fields["CONFLICTS"] = "\n".join(conflicts)
    return "".join(f"%{k}%\n{v}\n\n" for k, v in fields.items()).encode()


def database(entries):
    """Gzipped tar in the sync-database layout: <name>-<version>/desc."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for (name, version), data in entries.items():
            directory = tarfile.TarInfo(f"{name}-{version}")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            info = tarfile.TarInfo(f"{name}-{version}/desc")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class World:
    """Synthetic mirror: three databases, packages, a signed rootfs."""

    def __init__(self, *, builddate=FRESH):
        self.packages = {}
        rows = {"core": [("openssl", "3.6.4-1", "aarch64")],
                "extra": [(n, "1.0-1", "aarch64") for n in live.ROOT_NAMES] + [("pango", "1:1.59.0-1", "aarch64")],
                "alarm": [("raspberrypi-firmware", "20261201-1", "any")]}
        self.blobs = {live.ROOTFS_URL: b"rootfs-bytes", live.ROOTFS_URL + ".sig": b"rootfs-sig"}
        for repo, items in rows.items():
            entries = {}
            for name, version, arch in items:
                body = f"pkg-{name}".encode()
                conflicts = ["openssl-3<3.6", "python"] if name == "openssl" else None
                entries[(name, version)] = desc(name, version, arch, body, builddate,
                                                conflicts=conflicts)
                filename = f"{name}-{version}-{arch}.pkg.tar.xz"
                self.packages[(repo, name)] = (filename, body)
                self.blobs[live.package_url(repo, filename)] = body
            self.blobs[live.database_url(repo)] = database(entries)

    def plan_lines(self, names):
        lines = []
        for repo, name in names:
            filename, _ = self.packages[(repo, name)]
            version, arch = filename[len(name) + 1:-len(".pkg.tar.xz")].rsplit("-", 1)
            lines.append(f"RSP pkg {repo} {name} {version} {arch} {filename}\n")
        return lines

    def plan_output(self, names=None):
        names = names or [("core", "openssl"), *(("extra", n) for n in live.ROOT_NAMES),
                          ("extra", "pango")]
        return ("RSP sync\n" + "".join(self.plan_lines(names)) + "RSP plan\nRSP done\n").encode()


class LiveFetcher:
    def __init__(self, blobs):
        self.blobs = dict(blobs)
        self.urls = []
        self.rootfs_attempts = 0

    def fetch_live(self, url, destination, limit, deadline):
        self.urls.append(url)
        if url == live.ROOTFS_URL:
            self.rootfs_attempts += 1
        data = self.blobs.get(url)
        if data is None:
            raise SdkRefusal("INPUT_TRANSPORT")
        if len(data) > limit:
            raise SdkRefusal("INPUT_SIZE")
        with open(destination, "xb") as stream:
            stream.write(data)
        return len(data), sha(data)

    def fetch(self, url, destination, size, sha256, deadline, *, rootfs_url):
        self.urls.append(url)
        assert rootfs_url == live.ROOTFS_URL
        data = self.blobs.get(url)
        if data is None:
            raise SdkRefusal("INPUT_TRANSPORT")
        with open(destination, "xb") as stream:
            stream.write(data)
        check_file(Path(destination), size, sha256)


class LiveEngine(FakeEngine):
    def __init__(self):
        super().__init__()
        self.install_output = install_tokens(LIVE_INSTALL_STAGES)
        self.plan_output, self.plan_code = b"", 0
        self.gpg_results = []

    def run(self, argv, *, cwd=None, env=None):
        if argv[0] == "gpgv" and self.gpg_results:
            default, self.gpg_status = self.gpg_status, self.gpg_results.pop(0)
            try:
                return super().run(argv, cwd=cwd, env=env)
            finally:
                self.gpg_status = default
        return super().run(argv, cwd=cwd, env=env)

    def _start(self, a):
        if a[0] == "--attach":
            doc = self.containers[a[1]]
            if doc["Labels"].get(ROLE_LABEL) == "planner":
                doc.update(Status="exited", Running=False, ExitCode=self.plan_code)
                return self.plan_code, self.plan_output, b""
        return super()._start(a)


class LiveHarness(Harness):
    def __init__(self, test, *, builddate=FRESH):
        super().__init__(test)
        self.world = World(builddate=builddate)
        self.engine = LiveEngine()
        self.engine.plan_output = self.world.plan_output()
        self.fetcher = LiveFetcher(self.world.blobs)
        self.inspected = []

    def seams(self, **overrides):
        values = dict(fetcher=self.fetcher,
                      inspect_rootfs=lambda path: self.inspected.append(path) or {
                          "members": 1, "declaredBytes": 1, "literalEscapes": 0, "setIdMembers": 0},
                      pins_loader=lambda: self.fail("live never loads pins"),
                      runner_identity=lambda: (self.uid, self.gid), nonce=lambda: NONCE, live=True)
        values.update(overrides)
        return archarm_sdk._Seams(**values)


class LiveLeaseTest(unittest.TestCase):
    def refusal(self, harness, label):
        lease = harness.lease()
        with self.assertRaises(SdkRefusal) as caught:
            with lease:
                pass
        self.assertEqual(caught.exception.label, label)
        self.assertTrue(lease.records["cleanupComplete"])
        self.assertFalse((harness.root / "work").exists())
        return lease

    def test_success_resolves_verifies_and_installs_offline(self):
        h = LiveHarness(self)
        lease = h.lease()
        with lease:
            records = lease.records
            self.assertEqual(records["schema"], "rs9.archarm-sdk-lease.v2")
            self.assertEqual(records["profile"], "live")
            self.assertNotIn("digests", records)
            self.assertNotIn("pinsMatchQualifiedOrigin", records)
            self.assertEqual(set(records["flags"]), set(live.FLAG_KEYS))
            self.assertTrue(all(records["flags"].values()), records["flags"])
            resolution = records["resolution"]
            self.assertEqual(set(resolution), {"rootfs", "databases", "freshnessFloor", "packages",
                                               "allowedRemovals"})
            self.assertEqual(resolution["allowedRemovals"], ["openssl-3"])
            self.assertEqual((h.root / "work/inputs/removals.txt").read_text(), "openssl-3\n")
            self.assertEqual(resolution["rootfs"]["sha256"], sha(b"rootfs-bytes"))
            self.assertEqual(resolution["rootfs"]["signatureTime"], 1767225600)
            self.assertEqual(set(resolution["databases"]), set(live.REPOSITORIES))
            self.assertEqual([p["name"] for p in resolution["packages"]],
                             ["openssl", *live.ROOT_NAMES, "pango"])
            self.assertEqual(records["counts"]["packagesPlanned"], 8)
            self.assertEqual(records["counts"]["packageSignaturesVerified"], 8)
            plan_file = h.root / "work/inputs/plan.txt"
            self.assertIn("pango 1:1.59.0-1\n", plan_file.read_text())
            # Every role, including the planner, is created without a network.
            for row in h.engine.docker_calls(["create"]):
                self.assertEqual(row[row.index("--network") + 1], "none")
            planner = h.engine.created("planner")
            self.assertEqual(len(planner), 1)
            self.assertNotIn("--cap-add", planner[0])
            mount = planner[0][planner[0].index("--mount") + 1]
            self.assertTrue(mount.endswith(f"target={live.PLAN_TARGET},readonly"), mount)
            installer = h.engine.created("installer")[0]
            script = installer[-1]
            self.assertIn("mark result", script)
            self.assertIn("--noprogressbar --ask 4 ", script)
            self.assertNotIn("base_changed", script)
            self.assertIn('-eq 8 || fail inputs', script)
            # Packages came from database URLs; the pinned mirror pins were never read.
            self.assertIn(live.package_url("extra", "pango-1:1.59.0-1-aarch64.pkg.tar.xz"),
                          h.fetcher.urls)
            self.assertEqual(h.engine.role_docs("planner"), [])
        self.assertFalse((h.root / "work").exists())

    def test_stale_databases_refuse_before_any_container(self):
        h = LiveHarness(self, builddate=live.DATABASE_FRESHNESS_FLOOR - 1)
        self.refusal(h, "LIVE_DATABASE_STALE")
        self.assertEqual(h.engine.docker_calls(["create"]), [])

    def test_plan_naming_an_unknown_file_refuses(self):
        h = LiveHarness(self)
        h.engine.plan_output = (b"RSP sync\nRSP pkg extra python 9.9-1 aarch64 "
                                b"python-9.9-1-aarch64.pkg.tar.xz\nRSP plan\nRSP done\n")
        self.refusal(h, "LIVE_PLAN")

    def test_planner_failure_token_refuses(self):
        h = LiveHarness(self)
        h.engine.plan_output, h.engine.plan_code = b"RSP sync\nRSP fail plan\n", 1
        self.refusal(h, "PLAN_PLAN")

    def test_package_differing_from_its_database_digest_refuses(self):
        h = LiveHarness(self)
        filename, _ = h.world.packages[("extra", "pango")]
        h.fetcher.blobs[live.package_url("extra", filename)] = b"pkg-pangX"  # same length
        lease = self.refusal(h, "INPUT_HASH")
        self.assertFalse(lease.records["flags"]["packageDigestsMatchDatabase"])

    def test_package_signature_failure_refuses(self):
        h = LiveHarness(self)
        bad = b"[GNUPG:] BADSIG 77193F152BDBE6A6 ArchARM\n"
        good = h.engine.gpg_status
        h.engine.gpg_results = [good, good, good, bad]
        self.refusal(h, "PACKAGE_SIGNATURE")

    def test_rootfs_signature_retries_the_pair_once(self):
        h = LiveHarness(self)
        bad = b"[GNUPG:] BADSIG 77193F152BDBE6A6 ArchARM\n"
        h.engine.gpg_results = [bad]
        with h.lease():
            pass
        self.assertEqual(h.fetcher.rootfs_attempts, 2)

    def test_rootfs_signature_failing_twice_refuses(self):
        h = LiveHarness(self)
        bad = b"[GNUPG:] BADSIG 77193F152BDBE6A6 ArchARM\n"
        h.engine.gpg_results = [bad, bad]
        self.refusal(h, "ROOTFS_SIGNATURE")
        self.assertEqual(h.fetcher.rootfs_attempts, 2)

    def test_installer_result_failure_refuses(self):
        h = LiveHarness(self)
        h.engine.install_output = install_tokens(LIVE_INSTALL_STAGES[:3], failure="result")
        h.engine.install_code = 1
        self.refusal(h, "INSTALL_RESULT")

    def test_pacman_failure_diagnostics_reach_the_job_log_not_the_receipt(self):
        h = LiveHarness(self)
        h.engine.install_output = (install_tokens(LIVE_INSTALL_STAGES[:2])
                                   + b"RSI diag (4/21) Creating system user accounts...\n"
                                   b"RSI diag error: command failed to execute correctly\n"
                                   b"RSI fail pacman_error\n")
        h.engine.install_code = 1
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.refusal(h, "INSTALL_PACMAN_ERROR")
        self.assertIn("rs9 archarm installer: (4/21) Creating system user accounts...",
                      stderr.getvalue())
        self.assertIn("rs9 archarm installer: error: command failed to execute correctly",
                      stderr.getvalue())

    def test_diagnostics_outside_the_failure_block_refuse_the_output(self):
        h = LiveHarness(self)
        h.engine.install_output = (b"RSI inputs\nRSI diag stray\nRSI keyring\n"
                                   b"RSI fail pacman_error\n")
        h.engine.install_code = 1
        self.refusal(h, "INSTALL_OUTPUT")

    def test_real_seams_select_live_without_pins(self):
        seams = archarm_sdk._real_seams("live")
        self.assertTrue(seams.live)
        with self.assertRaises(SdkRefusal):
            seams.pins_loader()


class LiveParsingTest(unittest.TestCase):
    def write(self, data):
        handle = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(Path(handle.name).unlink)
        handle.write(data)
        handle.close()
        return handle.name

    def test_database_parses_and_reports_newest_build(self):
        path = self.write(database({("a", "1-1"): desc("a", "1-1", "any", b"x", builddate=FRESH),
                                    ("b", "2-1"): desc("b", "2-1", "aarch64", b"y", builddate=FRESH + 5)}))
        entries, newest, skipped = live.parse_database(path, "core")
        self.assertEqual((newest, skipped), (FRESH + 5, 0))
        self.assertEqual(entries["b-2-1-aarch64.pkg.tar.xz"]["sha256"], sha(b"y"))

    def test_database_refuses_inconsistent_or_duplicate_entries(self):
        cases = {
            "filename": {("a", "1-1"): desc("a", "1-1", "any", b"x", filename="b-1-1-any.pkg.tar.xz")},
            "arch": {("a", "1-1"): desc("a", "1-1", "x86_64", b"x")},
            "unsigned": {("a", "1-1"): desc("a", "1-1", "any", b"x").replace(b"%PGPSIG%", b"%OTHER%")},
            "duplicate": {("a", "1-1"): desc("a", "1-1", "any", b"x"),
                          ("a", "1-2"): desc("a", "1-2", "any", b"x")},
        }
        for name, entries in cases.items():
            with self.subTest(case=name), self.assertRaises(SdkRefusal) as caught:
                live.parse_database(self.write(database(entries)), "core")
            self.assertEqual(caught.exception.label, "LIVE_DATABASE")

    def test_plan_refuses_extra_fields_order_and_unknown_repository(self):
        world = World()
        databases = {r: live.parse_database(self.write(world.blobs[live.database_url(r)]), r)[0]
                     for r in live.REPOSITORIES}
        good = world.plan_output()
        self.assertEqual(len(live.parse_plan(good, databases)), 8)
        for bad in (good.replace(b"RSP sync\n", b""), good + b"RSP extra\n",
                    good.replace(b"RSP pkg core", b"RSP pkg testing"),
                    good.replace(b"RSP done\n", b"RSP done"),
                    good.replace(b"RSP pkg core openssl", b"RSP pkg core openssl x")):
            with self.subTest(bad=bad[:40]), self.assertRaises(SdkRefusal):
                live.parse_plan(bad, databases)

    def test_malformed_entries_are_skipped_but_cannot_be_planned(self):
        path = self.write(database({("good", "1-1"): desc("good", "1-1", "any", b"x"),
                                    **{(f"g{i}", "1-1"): desc(f"g{i}", "1-1", "any", b"x") for i in range(9)},
                                    ("Bad", "1-1"): desc("Bad", "1-1", "any", b"x")}))
        entries, _, skipped = live.parse_database(path, "core")
        self.assertEqual((len(entries), skipped), (10, 1))
        plan = b"RSP sync\nRSP pkg core Bad 1-1 any Bad-1-1-any.pkg.tar.xz\nRSP plan\nRSP done\n"
        with self.assertRaises(SdkRefusal):
            live.parse_plan(plan, {"core": entries, "extra": {}, "alarm": {}})

    def test_mostly_malformed_database_refuses(self):
        path = self.write(database({("good", "1-1"): desc("good", "1-1", "any", b"x"),
                                    ("Bad", "1-1"): desc("Bad", "1-1", "any", b"x")}))
        with self.assertRaises(SdkRefusal):
            live.parse_database(path, "core")

    def test_plan_refuses_a_package_above_the_download_cap(self):
        big = live.MAX_LIVE_PACKAGE_FILE_BYTES + 1
        path = self.write(database({("big", "1-1"): desc("big", "1-1", "any", b"x", csize=big)}))
        entries = live.parse_database(path, "core")[0]
        plan = b"RSP sync\nRSP pkg core big 1-1 any big-1-1-any.pkg.tar.xz\nRSP plan\nRSP done\n"
        with self.assertRaises(SdkRefusal) as caught:
            live.parse_plan(plan, {"core": entries, "extra": {}, "alarm": {}})
        self.assertEqual(caught.exception.label, "LIVE_PLAN_LIMIT")

    def test_planner_never_upgrades_kernel_firmware_or_boot_packages(self):
        line = next(l for l in live.PLANNER_PACMAN_CONF.splitlines() if l.startswith("IgnorePkg = "))
        ignored = line.split(" = ", 1)[1].split()
        for pattern in ("linux-aarch64", "linux-firmware-*", "mkinitcpio"):
            self.assertIn(pattern, ignored)

    def test_package_url_encodes_epoch_like_the_mirror(self):
        self.assertEqual(live.package_url("extra", "pango-1:1.59.0-1-aarch64.pkg.tar.xz"),
                         live.MIRROR + "/aarch64/extra/pango-1%3A1.59.0-1-aarch64.pkg.tar.xz")
        with self.assertRaises(SdkRefusal):
            live.package_url("extra", "../evil.pkg.tar.xz")

    def test_planner_is_offline_capless_and_reads_one_bind(self):
        self.assertEqual(profile_for("planner", "0:0").cap_add, ())
        self.assertEqual([b.readonly for b in planner_binds("/x")], [True])
        script = live.planner_cmd()[2]
        self.assertIn("--print", script)
        self.assertNotIn(" -y", script)
        self.assertIn("SigLevel = Never", live.PLANNER_PACMAN_CONF)

    def test_live_install_script_checks_the_plan_and_cleans_sync_state(self):
        script = render_install_script(count=300, uid=1000, gid=1000, live=True)
        self.assertIn('comm -23 "$T/plan" "$T/after"', script)
        self.assertIn("rm -f /var/lib/pacman/sync/*.db", script)
        self.assertIn("mark result", script)
        self.assertIn("{ pacman_diag; fail pacman_exit; }", script)
        self.assertIn("then pacman_diag; fail pacman_error; fi", script)
        self.assertNotIn("pacman_diag", render_install_script(count=139, uid=1000, gid=1000))
        mask = script.index('ln -s /dev/null "/etc/pacman.d/hooks/$h"')
        unmask = script.index('rm -f -- "/etc/pacman.d/hooks/$h"')
        install = script.index("-U --noconfirm")
        self.assertLess(mask, install)
        self.assertLess(install, unmask)
        self.assertLess(unmask, script.index("mark pacman"))
        self.assertIn("for h in 10-openssh-mark-sshd-for-restart.hook; do", script)
        self.assertNotIn("/etc/pacman.d/hooks/$h",
                         render_install_script(count=139, uid=1000, gid=1000))

        with self.assertRaises(SdkRefusal):
            render_install_script(count=513, uid=1000, gid=1000, live=True)
        with self.assertRaises(SdkRefusal):
            render_install_script(count=141, uid=1000, gid=1000, live=True, openssl_transition=True)
        self.assertIn('comm -23 - "$T/removals"', script)
        self.assertIn(" --ask 4 ", script)
        self.assertNotIn("--ask", render_install_script(count=139, uid=1000, gid=1000))

    def test_masked_hook_names_are_plain_hook_files(self):
        for name in live.MASKED_HOOKS:
            self.assertRegex(name, live.HOOK_NAME_RE)
        for bad in ("../x.hook", "x.hook; rm -rf /", "x", "/etc/x.hook", ".hidden.hook"):
            self.assertIsNone(live.HOOK_NAME_RE.fullmatch(bad), bad)

    def test_fetch_live_accepts_only_closed_live_urls(self):
        fetcher = AnonymousFetcher(opener_factory=lambda: self.fail("no network"))
        for url in (live.MIRROR + "/aarch64/core/core.files", "https://example.org/core.db",
                    live.package_url("core", "a-1-1-any.pkg.tar.xz")):
            with self.subTest(url=url), self.assertRaises(SdkRefusal) as caught:
                fetcher.fetch_live(url, "/nonexistent", 10, 0)
            self.assertEqual(caught.exception.label, "INPUT_URL")


class LiveRootfsTest(unittest.TestCase):
    def archive(self, members):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for info, data in members:
                archive.addfile(info, io.BytesIO(data) if data is not None else None)
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
        self.addCleanup(Path(handle.name).unlink)
        handle.write(buffer.getvalue())
        handle.close()
        return handle.name

    def member(self, name, data=b"x", **attrs):
        info = tarfile.TarInfo(name)
        info.size = len(data) if data is not None else 0
        for key, value in attrs.items():
            setattr(info, key, value)
        return info, data

    def inspect(self, path, members=100, size=1000):
        return inspect_members_live(path, max_members=members, max_declared_bytes=size)

    def test_records_escapes_setid_files_and_setgid_directories(self):
        journal = tarfile.TarInfo("var/log/journal")
        journal.type, journal.mode = tarfile.DIRTYPE, 0o2755
        path = self.archive([self.member("usr/lib/a\\x2db.slice"),
                             self.member("usr/bin/mount", mode=0o4755), (journal, None)])
        observed = self.inspect(path)
        self.assertEqual((observed["literalEscapes"], observed["setIdMembers"]), (1, 2))

    def test_refuses_unsafe_or_oversized_archives(self):
        link = tarfile.TarInfo("etc/evil")
        link.type, link.linkname = tarfile.SYMTYPE, "../../../escape"
        setid_link = tarfile.TarInfo("usr/bin/su")
        setid_link.type, setid_link.linkname, setid_link.mode = tarfile.SYMTYPE, "busybox", 0o4755
        cases = [([self.member("/abs")], "MEMBER_NAME"),
                 ([(link, None)], "LINK_ESCAPE"),
                 ([(setid_link, None)], "SETID_INVENTORY"),
                 ([self.member("a"), self.member("a")], "DUPLICATE_MEMBER"),
                 ([self.member(f"f{i}") for i in range(3)], "ARCHIVE_LIMIT")]
        for members, label in cases:
            with self.subTest(label=label), self.assertRaises(SdkRefusal) as caught:
                self.inspect(self.archive(members), members=2)
            self.assertEqual(caught.exception.label, label)


if __name__ == "__main__":
    unittest.main()
