"""Local registration upgrade and interruption coverage."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest import mock

from rs9 import instance as instance_module
from rs9.errors import ContractError
from rs9.instance import (
    TRANSACTION_FILE,
    STATE_FILE,
    apply_consumer_upgrade,
    init_instance,
    inspect_instance,
    plan_instance,
    register_consumer,
)

ROOT = Path(__file__).resolve().parents[1]
TF_PROJECT = ROOT / "examples" / "theme-forge" / "theme-forge-nebular-fusion"
DESTINATIONS = ROOT / "examples" / "destinations.example.toml"


class InstanceUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="rs9-instance-")
        self.addCleanup(self.temp.cleanup)
        self.publisher = Path(self.temp.name) / "publisher"
        self.publisher.mkdir()

    def init(self) -> dict:
        return dict(init_instance(
            self.publisher,
            instance_id="example-publisher",
            publisher_repository="Example/rs9-publisher",
            publisher_branch="main",
            engine_version="unreleased",
        ))

    def register_tf(self, *, consumer_id: str = "nebular", project: Path = TF_PROJECT,
                    destinations: Path = DESTINATIONS, version_provider=None) -> dict:
        return dict(register_consumer(
            self.publisher,
            consumer_id=consumer_id,
            project=project,
            destinations=destinations,
            destination_id="kfa-homebrew-tap",
            package_id="main",
            version_provider=version_provider,
        ))

    def test_doctor_reports_managed_state_without_a_consumer_checkout(self) -> None:
        self.init()
        self.register_tf(version_provider=lambda: "unreleased")
        unrelated = self.publisher / "operator-notes.txt"
        unrelated.write_text("manual file", encoding="utf-8")
        state = self.publisher / STATE_FILE
        original = state.read_bytes()
        state_inode = state.stat().st_ino

        result = inspect_instance(self.publisher, runtime_version="unreleased")
        self.assertEqual(result["outcome"], "noop")
        self.assertEqual(result["registeredConsumers"], ["nebular"])
        self.assertIsNone(result["pendingTransaction"])
        self.assertEqual(result["remoteState"], "unknown")
        self.assertFalse(result["publicationAuthority"])
        self.assertEqual((state.read_bytes(), state.stat().st_ino), (original, state_inode))
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "manual file")
        self.assertEqual(inspect_instance(self.publisher, runtime_version="unreleased"), result)

        state.write_bytes(original + b" ")
        result = inspect_instance(self.publisher, runtime_version="unreleased")
        self.assertEqual(result["outcome"], "drift")
        self.assertEqual(next(row for row in result["files"] if row["path"] == STATE_FILE)["state"], "drift")
        self.assertEqual(state.read_bytes(), original + b" ")
        with self.assertRaisesRegex(ContractError, "ENGINE_VERSION_MISMATCH"):
            inspect_instance(self.publisher, runtime_version="0.0.0")

    def test_doctor_reports_pending_registration_without_resuming(self) -> None:
        self.init()
        with mock.patch.object(instance_module, "_atomic_replace_control", side_effect=RuntimeError("interrupt")):
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                self.register_tf(version_provider=lambda: "unreleased")
        marker = self.publisher / TRANSACTION_FILE
        previous = marker.read_bytes()
        result = inspect_instance(self.publisher, runtime_version="unreleased")
        self.assertEqual(result["outcome"], "interrupted")
        self.assertEqual(result["pendingTransaction"]["consumer_id"], "nebular")
        self.assertEqual(marker.read_bytes(), previous)

    def test_registration_review_checks_preimages_and_writes_only_on_apply(self) -> None:
        self.init()
        project = Path(self.temp.name) / "registration-project"
        shutil.copytree(TF_PROJECT, project)
        options = dict(consumer_id="nebular", project=project, destinations=DESTINATIONS,
                       destination_id="kfa-homebrew-tap", package_id="main",
                       version_provider=lambda: "unreleased")

        def snapshot():
            return {path.relative_to(self.publisher): (path.read_bytes(), path.stat().st_ino)
                    for path in self.publisher.rglob("*") if path.is_file()}

        before = snapshot()
        plan = register_consumer(self.publisher, **options, dry_run=True)
        self.assertEqual(plan["outcome"], "ready")
        self.assertFalse(plan["publicationAuthority"])
        self.assertEqual(register_consumer(self.publisher, **options, dry_run=True), plan)
        self.assertEqual(snapshot(), before)

        config = project / ".rs9/homebrew.toml"
        original = config.read_bytes()
        config.write_bytes(original + b"\n# changed after review\n")
        with self.assertRaisesRegex(ContractError, "REGISTRATION_PLAN_CHANGED"):
            register_consumer(self.publisher, **options, expected_plan_sha256=plan["planSha256"])
        self.assertEqual(snapshot(), before)
        config.write_bytes(original)

        # Remove an exact managed file between admission and the actual staging read.
        path = self.publisher / ".rs9-instance/scaffold/review-checklist.md"
        original_scaffold = path.read_bytes()
        commit = instance_module._commit

        def changed(root, *args, **kwargs):
            path.unlink()
            return commit(root, *args, **kwargs)

        with mock.patch.object(instance_module, "_commit", side_effect=changed):
            with self.assertRaisesRegex(ContractError, "REGISTRATION_PLAN_CHANGED"):
                register_consumer(self.publisher, **options, expected_plan_sha256=plan["planSha256"])
        self.assertFalse((self.publisher / TRANSACTION_FILE).exists())
        self.assertFalse(list(self.publisher.glob(".rs9-instance-stage-*")))
        self.assertFalse(path.exists())
        path.write_bytes(original_scaffold)
        path.chmod(0o644)

        self.assertEqual(register_consumer(
            self.publisher, **options, expected_plan_sha256=plan["planSha256"],
        )["outcome"], "created")
        ready_again = register_consumer(self.publisher, **options, dry_run=True)
        self.assertEqual(ready_again["outcome"], "noop")
        self.assertNotEqual(ready_again["planSha256"], plan["planSha256"])
        after = snapshot()
        self.assertEqual(register_consumer(
            self.publisher, **options, expected_plan_sha256=ready_again["planSha256"],
        )["outcome"], "noop")
        self.assertEqual(snapshot(), after)

    def test_registration_uses_caller_owned_publisher_lock(self) -> None:
        self.init()
        options = dict(consumer_id="nebular", project=TF_PROJECT, destinations=DESTINATIONS,
                       destination_id="kfa-homebrew-tap", package_id="main",
                       version_provider=lambda: "unreleased")
        first = register_consumer(self.publisher, dry_run=True, **options)
        root_fd = instance_module._open_root(self.publisher)
        try:
            instance_module._lock_local_writer(root_fd)
            with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                register_consumer(self.publisher, expected_plan_sha256=first["planSha256"], **options)
            self.assertFalse((self.publisher / TRANSACTION_FILE).exists())

            result = instance_module._register_consumer_at(
                self.publisher, root_fd, writer_locked=True,
                expected_plan_sha256=first["planSha256"], **options,
            )
            self.assertEqual(result["outcome"], "created")
            state = self.publisher / STATE_FILE
            saved = (state.read_bytes(), state.stat().st_ino)
            with self.assertRaisesRegex(ContractError, "REGISTRATION_PLAN_CHANGED"):
                instance_module._register_consumer_at(
                    self.publisher, root_fd, writer_locked=True,
                    expected_plan_sha256=first["planSha256"], **options,
                )
            self.assertEqual((state.read_bytes(), state.stat().st_ino), saved)
            next_plan = register_consumer(self.publisher, dry_run=True, **options)
            self.assertEqual(next_plan["outcome"], "noop")
            with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                register_consumer(self.publisher, expected_plan_sha256=next_plan["planSha256"], **options)
        finally:
            os.close(root_fd)
        self.assertEqual(register_consumer(
            self.publisher, expected_plan_sha256=next_plan["planSha256"], **options,
        )["outcome"], "noop")
        self.assertEqual((state.read_bytes(), state.stat().st_ino), saved)

    def test_held_registration_stages_in_the_opened_root_after_rename(self) -> None:
        self.init()
        options = dict(consumer_id="nebular", project=TF_PROJECT, destinations=DESTINATIONS,
                       destination_id="kfa-homebrew-tap", package_id="main",
                       version_provider=lambda: "unreleased")
        review = register_consumer(self.publisher, dry_run=True, **options)
        held_root = self.publisher.with_name("held-publisher")
        root_fd = instance_module._open_root(self.publisher)
        try:
            instance_module._lock_local_writer(root_fd)
            self.publisher.rename(held_root)
            self.publisher.mkdir()
            sentinel = self.publisher / "unrelated.txt"
            sentinel.write_text("replacement root", encoding="utf-8")
            with mock.patch.object(instance_module.tempfile, "mkdtemp",
                                   side_effect=AssertionError("caller-owned writer reopened its pathname")):
                result = instance_module._register_consumer_at(
                    self.publisher, root_fd, writer_locked=True,
                    expected_plan_sha256=review["planSha256"], **options,
                )
            self.assertEqual(result["outcome"], "created")
            self.assertEqual(list(self.publisher.iterdir()), [sentinel])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "replacement root")
            self.assertFalse(list(held_root.glob(".rs9-instance-upgrade-*")))
            self.assertEqual(inspect_instance(held_root, runtime_version="unreleased")["outcome"], "noop")
        finally:
            os.close(root_fd)

    def test_staging_cleanup_failure_preserves_result_and_primary_error(self) -> None:
        self.init()
        options = dict(consumer_id="nebular", project=TF_PROJECT, destinations=DESTINATIONS,
                       destination_id="kfa-homebrew-tap", package_id="main",
                       version_provider=lambda: "unreleased")
        original_unlink = os.unlink
        refused = []

        def fail_owned_unlink(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".rs9-instance-upgrade-"):
                refused.append(path)
                raise PermissionError("injected failed staging cleanup")
            return original_unlink(path, *args, **kwargs)

        fd = instance_module._open_root(self.publisher)
        try:
            instance_module._lock_local_writer(fd)
            review = instance_module._register_consumer_at(
                self.publisher, fd, writer_locked=True, dry_run=True, **options,
            )
            with mock.patch.object(instance_module.os, "unlink", side_effect=fail_owned_unlink):
                result = instance_module._register_consumer_at(self.publisher, fd, writer_locked=True,
                    expected_plan_sha256=review["planSha256"], **options)
            self.assertEqual(result["outcome"], "created")
            self.assertTrue(result["cleanupPending"])
            self.assertTrue(refused and all((self.publisher / name).is_file() for name in refused))
            self.assertFalse((self.publisher / TRANSACTION_FILE).exists())

            another = {**options, "consumer_id": "another"}
            review = instance_module._register_consumer_at(
                self.publisher, fd, writer_locked=True, dry_run=True, **another,
            )
            with (mock.patch.object(instance_module.os, "unlink", side_effect=fail_owned_unlink),
                  mock.patch.object(instance_module, "_atomic_replace_control",
                                    side_effect=ContractError("FIXTURE_PRIMARY", "injected operation failure"))):
                with self.assertRaisesRegex(ContractError, "FIXTURE_PRIMARY"):
                    instance_module._register_consumer_at(self.publisher, fd, writer_locked=True,
                        expected_plan_sha256=review["planSha256"], **another)
            self.assertTrue((self.publisher / TRANSACTION_FILE).exists())
        finally:
            os.close(fd)

    def test_registration_review_separates_matching_and_unrelated_transactions(self) -> None:
        self.init()
        options = dict(project=TF_PROJECT, destinations=DESTINATIONS, destination_id="kfa-homebrew-tap",
                       package_id="main", version_provider=lambda: "unreleased")
        with mock.patch.object(instance_module, "_atomic_replace_control", side_effect=RuntimeError("interrupt")):
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                register_consumer(self.publisher, **options, consumer_id="nebular")
        marker = self.publisher / TRANSACTION_FILE
        before = marker.read_bytes()
        resume = register_consumer(self.publisher, **options, consumer_id="nebular", dry_run=True)
        self.assertEqual(resume["outcome"], "resume")
        unrelated = register_consumer(self.publisher, **options, consumer_id="another", dry_run=True)
        self.assertEqual(unrelated["outcome"], "interrupted")
        self.assertNotIn("planSha256", unrelated)
        self.assertEqual(marker.read_bytes(), before)
        completed = register_consumer(self.publisher, **options, consumer_id="nebular",
                                      expected_plan_sha256=resume["planSha256"])
        self.assertEqual(completed["outcome"], "created")
        self.assertFalse(marker.exists())

    def test_upgrade_serializes_same_plan_recovery_and_other_local_writers(self) -> None:
        self.init()
        project = Path(self.temp.name) / "concurrent-consumer"
        shutil.copytree(TF_PROJECT, project)
        self.register_tf(project=project)
        config = project / ".rs9/homebrew.toml"
        config.write_bytes(config.read_bytes() + b"\n# reviewed concurrent check\n")
        args = dict(consumer_id="nebular", project=project, destinations=DESTINATIONS, version="0.6.1")
        review = plan_instance(self.publisher, **args, review_upgrade=True)

        def apply(*, dry_run=False):
            return apply_consumer_upgrade(self.publisher, **args, reviewed_plan=review,
                                          runtime_version="unreleased", dry_run=dry_run)

        paused, release = Event(), Event()
        unlink = instance_module._unlink_marker

        def hold_marker(fd):
            if paused.is_set():
                unlink(fd)
                return
            paused.set()
            if not release.wait(10):
                raise AssertionError("Timed out waiting to resume marker cleanup")
            unlink(fd)

        marker = self.publisher / TRANSACTION_FILE
        with mock.patch.object(instance_module, "_unlink_marker", side_effect=hold_marker):
            with ThreadPoolExecutor(max_workers=1) as executor:
                attempt = executor.submit(apply)
                try:
                    self.assertTrue(paused.wait(10))
                    before = (marker.read_bytes(), marker.stat().st_ino)
                    self.assertEqual(apply(dry_run=True)["outcome"], "resume")
                    with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                        apply()
                    with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                        self.register_tf(consumer_id="later")
                    self.assertEqual((marker.read_bytes(), marker.stat().st_ino), before)
                    self.assertFalse((self.publisher / ".rs9-instance/consumers/later.toml").exists())
                finally:
                    release.set()
                self.assertEqual(attempt.result(10)["outcome"], "applied")
        self.assertFalse(marker.exists())
        self.assertEqual(apply()["outcome"], "noop")
        self.assertEqual(self.register_tf(consumer_id="later")["outcome"], "created")

    def test_upgrade_recovers_between_registration_and_state_replacement(self) -> None:
        self.init()
        project = Path(self.temp.name) / "proposed-consumer"
        shutil.copytree(TF_PROJECT, project)
        self.register_tf(project=project)
        self.register_tf(consumer_id="unrelated")
        neighbor = self.publisher / ".rs9-instance/consumers/unrelated.toml"
        unchanged_neighbor = neighbor.read_bytes()
        homebrew = project / ".rs9/homebrew.toml"
        homebrew.write_bytes(homebrew.read_bytes() + b"\n# reviewed upgrade\n")
        args = dict(consumer_id="nebular", project=project, destinations=DESTINATIONS, version="0.6.1")
        reviewed = plan_instance(self.publisher, **args, review_upgrade=True)

        def apply(reviewed_plan=reviewed, *, dry_run=False):
            return apply_consumer_upgrade(
                self.publisher, **args, reviewed_plan=reviewed_plan, runtime_version="unreleased",
                dry_run=dry_run,
            )

        reject = dict(reviewed, normalizedIntentSha256="0" * 64)
        with self.assertRaisesRegex(ContractError, "UPGRADE_PLAN_CHANGED"):
            apply(reject)
        self.assertFalse((self.publisher / TRANSACTION_FILE).exists())

        replace = instance_module._atomic_replace_control
        foreign_staging = self.publisher / ".rs9-instance-upgrade-unrelated"
        foreign_staging.write_bytes(b"operator-owned staging-looking file")
        foreign_inode = foreign_staging.stat().st_ino

        def fail_second(root, stage, path, digest):
            if path == instance_module.STATE_FILE:
                raise RuntimeError("simulated interruption")
            return replace(root, stage, path, digest)

        with mock.patch.object(instance_module, "_atomic_replace_control", side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
                apply()
        self.assertEqual(list(self.publisher.glob(".rs9-instance-upgrade-*")), [foreign_staging])
        self.assertFalse(list(self.publisher.glob(".rs9-instance-stage-*")))
        marker = self.publisher / TRANSACTION_FILE
        self.assertEqual(json.loads(marker.read_bytes())["operation"], "upgrade")
        self.assertEqual(plan_instance(self.publisher, **args)["local"]["state"], "drift")
        changed_paths = [self.publisher / row["path"] for row in reviewed["changes"]]
        observed = (*changed_paths, marker, neighbor)
        preflight_before = [(path.read_bytes(), path.stat().st_ino) for path in observed]
        self.assertEqual(apply(dry_run=True)["outcome"], "resume")
        self.assertEqual([(path.read_bytes(), path.stat().st_ino) for path in observed], preflight_before)

        neighbor.write_bytes(unchanged_neighbor + b"\n# competing edit\n")
        with self.assertRaisesRegex(ContractError, "UPGRADE_PLAN_CHANGED"):
            apply(dry_run=True)
        with self.assertRaisesRegex(ContractError, "UPGRADE_PLAN_CHANGED"):
            apply()
        self.assertTrue(marker.exists())
        self.assertNotEqual(neighbor.read_bytes(), unchanged_neighbor)
        neighbor.write_bytes(unchanged_neighbor)
        with mock.patch.object(instance_module, "_unlink_marker", side_effect=RuntimeError("before cleanup")):
            with self.assertRaisesRegex(RuntimeError, "before cleanup"):
                apply()
        self.assertTrue(marker.is_file())
        completed_inodes = [path.stat().st_ino for path in changed_paths]
        self.assertEqual(apply(dry_run=True)["outcome"], "resume")
        self.assertTrue(marker.exists())
        self.assertEqual(apply()["outcome"], "applied")
        self.assertEqual([path.stat().st_ino for path in changed_paths], completed_inodes)
        self.assertEqual(apply()["outcome"], "noop")
        self.assertEqual(apply(dry_run=True)["outcome"], "noop")
        self.assertFalse(marker.exists())
        self.assertEqual(neighbor.read_bytes(), unchanged_neighbor)
        self.assertEqual(foreign_staging.read_bytes(), b"operator-owned staging-looking file")
        self.assertEqual(foreign_staging.stat().st_ino, foreign_inode)
        self.assertEqual(plan_instance(self.publisher, **args)["local"]["state"], "noop")
        self.assertEqual(apply(plan_instance(self.publisher, **args, review_upgrade=True))["changes"], [])
        fresh = plan_instance(self.publisher, **args, review_upgrade=True)
        self.assertTrue(apply(fresh, dry_run=True)["dryRun"])

    def test_upgrade_uses_one_inspected_publisher_directory(self) -> None:
        self.init()
        project = Path(self.temp.name) / "proposed-consumer"
        shutil.copytree(TF_PROJECT, project)
        self.register_tf(project=project)
        homebrew = project / ".rs9/homebrew.toml"
        homebrew.write_bytes(homebrew.read_bytes() + b"\n# reviewed upgrade\n")
        args = dict(consumer_id="nebular", project=project, destinations=DESTINATIONS, version="0.6.1")
        reviewed = plan_instance(self.publisher, **args, review_upgrade=True)

        with mock.patch.object(instance_module, "_open_root", wraps=instance_module._open_root) as opened:
            result = apply_consumer_upgrade(
                self.publisher, **args, reviewed_plan=reviewed, runtime_version="unreleased",
            )
        self.assertEqual(result["outcome"], "applied")
        opened.assert_called_once()
        self.assertEqual(plan_instance(self.publisher, **args)["local"]["state"], "noop")

    def test_upgrade_cleanup_preserves_a_replaced_staging_name(self) -> None:
        self.init()
        project = Path(self.temp.name) / "proposed-consumer"
        shutil.copytree(TF_PROJECT, project)
        self.register_tf(project=project)
        homebrew = project / ".rs9/homebrew.toml"
        homebrew.write_bytes(homebrew.read_bytes() + b"\n# reviewed upgrade\n")
        args = dict(consumer_id="nebular", project=project, destinations=DESTINATIONS, version="0.6.1")
        reviewed = plan_instance(self.publisher, **args, review_upgrade=True)

        def replace_stage(root_fd, stage, path, digest):
            self.assertEqual(Path(stage).name, stage)
            old_inode = os.stat(stage, dir_fd=root_fd, follow_symlinks=False).st_ino
            os.unlink(stage, dir_fd=root_fd)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(stage, flags, 0o644, dir_fd=root_fd), "wb") as writer:
                self.assertNotEqual(os.fstat(writer.fileno()).st_ino, old_inode)
                writer.write(b"replacement from another writer")
            return "drift"

        with mock.patch.object(instance_module, "_atomic_replace_control", side_effect=replace_stage):
            with self.assertRaisesRegex(ContractError, "UPGRADE_PUBLISHER_STATE"):
                apply_consumer_upgrade(self.publisher, **args, reviewed_plan=reviewed, runtime_version="unreleased")
        (stage,) = self.publisher.glob(".rs9-instance-upgrade-*")
        self.assertEqual(stage.read_bytes(), b"replacement from another writer")
        self.assertTrue((self.publisher / TRANSACTION_FILE).is_file())
        result = apply_consumer_upgrade(
            self.publisher, **args, reviewed_plan=reviewed, runtime_version="unreleased",
        )
        self.assertEqual(result["outcome"], "applied")
        self.assertEqual(stage.read_bytes(), b"replacement from another writer")
