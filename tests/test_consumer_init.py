"""Consumer scaffolding uses the closed contract and never replaces existing files."""
import contextlib
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rs9 import cli, consumer_init, instance
from rs9.errors import ContractError
from rs9.normalizer import normalize


DESTINATIONS = Path(__file__).resolve().parents[1] / "examples/destinations.example.toml"
VERSION = "1.2.3"


def onboarding_binding(consumer_fd, publisher_fd):
    def root(fd):
        info = os.fstat(fd)
        return [info.st_dev, info.st_ino]

    return {
        "schema": "rs9.consumer-apply-binding.v1alpha1",
        "operationId": "a" * 32,
        "planSha256": "1" * 64,
        "destinationsSha256": "2" * 64,
        "consumerOutcome": "would-create",
        "consumerRoot": root(consumer_fd),
        "publisherRoot": root(publisher_fd),
        "consumerFiles": {name: {"before": None, "after": "3" * 64}
                          for name in ("project.toml", "releases.toml", "homebrew.toml")},
        "publisher": {
            "manifestSha256": "4" * 64,
            "beforeStateSha256": "5" * 64,
            "desiredStateSha256": "6" * 64,
            "reviewSha256": "7" * 64,
            "registrationSha256": "8" * 64,
            "managedPreimagesSha256": "9" * 64,
        },
    }


class ConsumerInitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name)
        self.readme = self.project / "README.md"
        self.readme.write_text("Existing content\n")

    def invoke(self, *options, destination="kfa-homebrew-tap", summary='Concise "notes" CLI', name="Notes", command="init"):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = cli.main([
                "--json", "consumer", command, str(self.project),
                "--id", "notes", "--name", name, "--repository", "Example/notes",
                "--summary", summary, "--license", "MIT", "--license-file", "LICENSE",
                "--command", "notes", "--python", ">=3.11", "--distribution", "notes-cli",
                "--package", "notes-cli", "--destinations", str(DESTINATIONS),
                "--destination", destination, "--version", VERSION, *options,
            ])
        return status, json.loads(output.getvalue() or errors.getvalue())

    def test_paired_roots_lock_by_identity_and_release_both_descriptors(self):
        left, right = (self.project / name for name in ("consumer", "publisher"))
        left.mkdir()
        right.mkdir()
        def identity(info):
            return info.st_dev, info.st_ino

        order = []
        def lock(fd):
            order.append(identity(os.fstat(fd)))
            instance._lock_local_writer(fd)

        with patch.object(consumer_init, "_lock_local_writer", side_effect=lock):
            for roots in ((left, right), (right, left)):
                with consumer_init._lock_onboarding_roots(*roots) as descriptors:
                    for root, fd in zip(roots, descriptors, strict=True):
                        self.assertTrue(os.path.samestat(os.fstat(fd), root.stat()))
                        peer = instance._open_root(root)
                        try:
                            with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                                instance._lock_local_writer(peer)
                        finally:
                            os.close(peer)
        self.assertEqual(order, sorted(identity(root.stat()) for root in (left, right)) * 2)
        self.assertFalse(list(left.iterdir()))
        self.assertFalse(list(right.iterdir()))

        first, second = sorted((left, right), key=lambda root: identity(root.stat()))
        held = instance._open_root(second)
        try:
            instance._lock_local_writer(held)
            with self.assertRaisesRegex(ContractError, "INSTANCE_BUSY"):
                with consumer_init._lock_onboarding_roots(left, right):
                    self.fail("busy directory admitted")
            available = instance._open_root(first)
            try:
                instance._lock_local_writer(available)
            finally:
                os.close(available)
        finally:
            os.close(held)

    def test_paired_roots_refuse_overlap_unsafe_ancestry_and_replacement(self):
        consumer, publisher, retired = (self.project / name for name in ("consumer", "publisher", "retired"))
        consumer.mkdir()
        publisher.mkdir()
        child = consumer / "nested"
        child.mkdir()
        link = self.project / "link"
        link.symlink_to(consumer, target_is_directory=True)
        for roots, code in (
            ((consumer, consumer), "CONSUMER_APPLY_ROOT_OVERLAP"),
            ((consumer, child), "CONSUMER_APPLY_ROOT_OVERLAP"),
            ((child, consumer), "CONSUMER_APPLY_ROOT_OVERLAP"),
            ((link / "nested", publisher), "CONSUMER_APPLY_ROOT"),
            ((consumer, publisher / ".." / "publisher"), "INVALID_PATH"),
        ):
            with self.subTest(code=code):
                with self.assertRaisesRegex(ContractError, code):
                    with consumer_init._lock_onboarding_roots(*roots):
                        self.fail("unexpected admission")

        renamed = False
        def lock(fd):
            nonlocal renamed
            instance._lock_local_writer(fd)
            if not renamed:
                publisher.rename(retired)
                publisher.mkdir()
                renamed = True

        with patch.object(consumer_init, "_lock_local_writer", side_effect=lock):
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_ROOT_CHANGED"):
                with consumer_init._lock_onboarding_roots(consumer, publisher):
                    self.fail("replacement admitted")
        for root in (consumer, publisher, retired):
            fd = instance._open_root(root)
            try:
                instance._lock_local_writer(fd)
            finally:
                os.close(fd)
        self.assertEqual(list(consumer.iterdir()), [child])
        self.assertFalse(list(publisher.iterdir()))
        self.assertFalse(list(retired.iterdir()))

    def test_onboarding_binding_is_private_and_cannot_be_replaced(self):
        consumer, publisher = (self.project / name for name in ("consumer", "publisher"))
        consumer.mkdir()
        publisher.mkdir()
        with consumer_init._lock_onboarding_roots(consumer, publisher) as (cfd, pfd):
            record = onboarding_binding(cfd, pfd)
            self.assertIsNone(consumer_init._read_onboarding_binding(cfd, pfd))
            consumer_init._write_onboarding_binding(cfd, pfd, record)
            path = publisher / consumer_init.ONBOARDING_RECORD
            initial = (path.read_bytes(), path.stat().st_ino)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(consumer_init._read_onboarding_binding(cfd, pfd), record)
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_EXISTS"):
                consumer_init._write_onboarding_binding(cfd, pfd, record)
            self.assertEqual((path.read_bytes(), path.stat().st_ino), initial)
            wrong_root = self.project / "different"
            wrong_root.mkdir()
            wrong_fd = instance._open_root(wrong_root)
            try:
                with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_ROOT"):
                    consumer_init._read_onboarding_binding(wrong_fd, pfd)
            finally:
                os.close(wrong_fd)
            peer = publisher / "other-link"
            os.link(path, peer)
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_UNSAFE"):
                consumer_init._read_onboarding_binding(cfd, pfd)
            self.assertEqual((path.read_bytes(), path.stat().st_ino), initial)
            self.assertFalse(list(consumer.iterdir()))

    def test_onboarding_binding_refuses_partial_and_untrusted_input(self):
        consumer, publisher = (self.project / name for name in ("consumer", "publisher"))
        consumer.mkdir()
        publisher.mkdir()
        with consumer_init._lock_onboarding_roots(consumer, publisher) as (cfd, pfd):
            record = onboarding_binding(cfd, pfd)
            path = publisher / consumer_init.ONBOARDING_RECORD
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_SCHEMA"):
                consumer_init._write_onboarding_binding(cfd, pfd, record | {"rawPath": "/Users/private"})
            self.assertFalse(path.exists())
            incomplete = b'{"schema":'
            path.write_bytes(incomplete)
            path.chmod(0o600)
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_SCHEMA"):
                consumer_init._read_onboarding_binding(cfd, pfd)
            self.assertEqual(path.read_bytes(), incomplete)
            path.unlink()
            unrelated = publisher / "owner-file"
            unrelated.write_text("preserve")
            path.symlink_to(unrelated)
            with self.assertRaisesRegex(ContractError, "CONSUMER_APPLY_BINDING_UNSAFE"):
                consumer_init._read_onboarding_binding(cfd, pfd)
            self.assertTrue(path.is_symlink())
            self.assertEqual(unrelated.read_text(), "preserve")

    def test_applies_reviewed_plan_and_preserves_noop_before_repeated_apply(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, preview = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, preview)
            before = sorted(str(p.relative_to(publisher)) for p in publisher.rglob("*"))
            status, refused = self.invoke("--publisher", str(publisher), "--expect-plan-sha256", "0" * 64, command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_PLAN_CHANGED")
            self.assertFalse(list(self.project.iterdir()))
            self.assertEqual(sorted(str(p.relative_to(publisher)) for p in publisher.rglob("*")), before)
            digest = preview["result"]["planSha256"]

            status, applied = self.invoke("--publisher", str(publisher), "--expect-plan-sha256", digest, command="apply")
            self.assertEqual(status, 0, applied)
            self.assertEqual(applied["result"]["outcome"], "applied")
            self.assertEqual(applied["result"]["consumerEffect"], "completed")
            self.assertEqual(applied["result"]["publisherEffect"], "completed")
            self.assertFalse(applied["result"]["publicationEnabled"])
            self.assertFalse((publisher / consumer_init.ONBOARDING_RECORD).exists())

            def snapshot(root):
                return {p.relative_to(root): (p.read_bytes(), p.stat().st_ino)
                        for p in root.rglob("*") if p.is_file()}

            before = snapshot(publisher), snapshot(self.project)
            status, preview = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, preview)
            status, repeated = self.invoke("--publisher", str(publisher), "--expect-plan-sha256",
                                           preview["result"]["planSha256"], command="apply")
            self.assertEqual(status, 0, repeated)
            self.assertEqual(repeated["result"]["outcome"], "noop")
            self.assertEqual((snapshot(publisher), snapshot(self.project)), before)

    def test_resumes_completed_consumer_before_registration(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        def pause(root, fd, **options):
            if not options.get("dry_run"):
                raise ContractError("FIXTURE_PAUSE", "injected failure before publisher application")
            return instance._register_consumer_at(root, fd, **options)

        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, preview = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, preview)
            options = ("--publisher", str(publisher), "--expect-plan-sha256", preview["result"]["planSha256"])
            with patch.object(consumer_init, "_register_consumer_at", side_effect=pause):
                status, held = self.invoke(*options, command="apply")
            self.assertEqual(status, 1, held)
            self.assertEqual(held["result"]["outcome"], "held")
            self.assertEqual(held["result"]["consumerEffect"], "completed")
            self.assertTrue(held["result"]["journalRetained"])
            self.assertFalse((publisher / instance._registration_path("notes")).exists())
            record = publisher / consumer_init.ONBOARDING_RECORD
            original = record.read_bytes()
            status, refused = self.invoke(*options, command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_BINDING_EXISTS")
            status, stale = self.invoke(*options, "--resume", summary="Different notes", command="apply")
            self.assertEqual(status, 1, stale)
            self.assertEqual(record.read_bytes(), original)
            self.assertFalse((publisher / instance._registration_path("notes")).exists())
            status, continued = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 0, continued)
            self.assertEqual(continued["result"]["outcome"], "resumed")
            self.assertFalse(record.exists())

    def test_reconciles_exact_completed_publisher_without_rewriting_managed_files(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")

        def pause(root, fd, **options):
            result = instance._register_consumer_at(root, fd, **options)
            if not options.get("dry_run"):
                self.assertEqual(result["outcome"], "created")
                raise ContractError("FIXTURE_PAUSE", "injected failure after registration")
            return result

        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, preview = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, preview)
            options = ("--publisher", str(publisher), "--expect-plan-sha256", preview["result"]["planSha256"])
            with patch.object(consumer_init, "_register_consumer_at", side_effect=pause):
                status, held = self.invoke(*options, command="apply")
            self.assertEqual(status, 1, held)
            self.assertTrue(held["result"]["journalRetained"])
            self.assertNotIn("cleanupPending", held["result"])

            def snapshot():
                return {p: (p.read_bytes(), p.stat().st_ino) for root in (self.project, publisher)
                        for p in root.rglob("*") if p.is_file() and p.name != consumer_init.ONBOARDING_RECORD}

            before = snapshot()
            with patch.object(consumer_init, "_initialize_directory", side_effect=AssertionError("unexpected consumer write")):
                status, reconciled = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 0, reconciled)
            self.assertEqual(reconciled["result"]["outcome"], "reconciled")
            self.assertFalse(reconciled["result"]["journalRetained"])
            self.assertEqual(snapshot(), before)

    def test_apply_reports_completed_effects_and_retains_binding_if_publisher_cleanup_fails(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        real_unlink = os.unlink
        state = publisher / instance.STATE_FILE

        def fail_publisher_cleanup(path, *args, **kwargs):
            fd = kwargs.get("dir_fd")
            if (fd is not None and path == instance._stage_role_name(instance.TRANSACTION_FILE)):
                raise PermissionError("injected publisher cleanup failure")
            return real_unlink(path, *args, **kwargs)

        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, preview = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, preview)
            options = ("--publisher", str(publisher), "--expect-plan-sha256", preview["result"]["planSha256"])
            with patch.object(os, "unlink", side_effect=fail_publisher_cleanup):
                status, held = self.invoke(*options, command="apply")
            self.assertEqual(status, 1, held)
            self.assertEqual(held["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertEqual(held["result"]["consumerEffect"], "completed")
            self.assertEqual(held["result"]["publisherEffect"], "completed")
            self.assertTrue(held["result"]["journalRetained"])
            binding = publisher / consumer_init.ONBOARDING_RECORD
            original = binding.read_bytes()
            registration = publisher / instance._registration_path("notes")
            before = [(path.read_bytes(), path.stat().st_ino) for path in (state, registration)]
            self.assertFalse((publisher / instance.TRANSACTION_FILE).exists())
            stage_name = f"{consumer_init._ONBOARDING_STAGE_PREFIX}{json.loads(original)['operationId']}"
            stage_dir = publisher / stage_name
            owned = stage_dir.with_name("held-publisher-stage")
            stage_dir.rename(owned)
            stage_dir.mkdir(mode=0o700)
            status, refused = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertEqual(binding.read_bytes(), original)
            stage_dir.rmdir()
            owned.rename(stage_dir)
            alien = stage_dir / "unknown"
            alien.write_bytes(b"preserve")
            status, refused = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertEqual(alien.read_bytes(), b"preserve")
            self.assertEqual(binding.read_bytes(), original)
            alien.unlink()
            role_path = stage_dir / instance._stage_role_name(instance.STATE_FILE)
            role_path.write_bytes(b"unknown bytes")
            status, refused = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertEqual(role_path.read_bytes(), b"unknown bytes")
            role_path.unlink()
            unrelated = publisher / "unrelated-file"
            unrelated.write_bytes(state.read_bytes())
            os.link(unrelated, role_path)
            status, refused = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertTrue(os.path.samefile(unrelated, role_path))
            role_path.unlink()
            status, recovered = self.invoke(*options, "--resume", command="apply")
            self.assertEqual(status, 0, recovered)
            self.assertEqual(recovered["result"]["outcome"], "reconciled")
            self.assertEqual([(path.read_bytes(), path.stat().st_ino) for path in (state, registration)], before)
            self.assertFalse(binding.exists())
            self.assertFalse(stage_dir.exists())

    def test_apply_preserves_the_primary_error_and_pending_cleanup(self):
        fixture = self.project
        for source in ("consumer-link", "publisher-exception", "publisher-drift"):
            with self.subTest(source=source):
                workspace = fixture / source
                workspace.mkdir()
                self.project = workspace / "consumer"
                self.project.mkdir()
                publisher = workspace / "publisher"
                publisher.mkdir()
                instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                                       publisher_branch="stable", engine_version="0.1.0")
                target = ".rs9/project.toml" if source == "consumer-link" else instance.TRANSACTION_FILE
                pending = instance._stage_role_name(target)
                real_link, real_unlink = os.link, os.unlink

                def link(original, destination, **options):
                    if source == "consumer-link" and original == pending and destination == "project.toml":
                        raise ContractError("FIXTURE_PRIMARY", "injected consumer link failure")
                    return real_link(original, destination, **options)

                def unlink(path, *args, **options):
                    if path == pending:
                        raise PermissionError("injected stage cleanup failure")
                    return real_unlink(path, *args, **options)

                def replace(*args, **options):
                    if source == "publisher-drift":
                        return "drift"
                    if source == "publisher-exception":
                        raise ContractError("FIXTURE_PRIMARY", "injected publisher state replacement failure")
                    raise AssertionError("publisher was entered after a failed consumer install")

                with patch.object(cli, "distribution_version", return_value="0.1.0"):
                    status, plan = self.invoke("--publisher", str(publisher), command="plan")
                    self.assertEqual(status, 0, plan)
                    options = ("--publisher", str(publisher), "--expect-plan-sha256", plan["result"]["planSha256"])
                    with patch.object(os, "link", side_effect=link), patch.object(os, "unlink", side_effect=unlink), \
                            patch.object(instance, "_atomic_replace_control", side_effect=replace):
                        status, held = self.invoke(*options, command="apply")
                    self.assertEqual(status, 1, held)
                    code = "CONSUMER_APPLY_VERIFY" if source == "publisher-drift" else "FIXTURE_PRIMARY"
                    self.assertEqual(held["error"]["code"], code)
                    effects = ("uncertain", "pending") if source == "consumer-link" else ("completed", "uncertain")
                    self.assertEqual((held["result"]["consumerEffect"], held["result"]["publisherEffect"]), effects)
                    self.assertTrue(held["result"]["cleanupPending"])
                    self.assertTrue(held["result"]["journalRetained"])
                    root = self.project if source == "consumer-link" else publisher
                    stage_dir, = root.glob(f"{consumer_init._ONBOARDING_STAGE_PREFIX}*")
                    self.assertTrue((stage_dir / pending).is_file())
                    status, recovered = self.invoke(*options, "--resume", command="apply")
                    self.assertEqual(status, 0, recovered)
                    self.assertEqual(recovered["result"]["outcome"], "resumed")
                    self.assertNotIn("cleanupPending", recovered["result"])
                    self.assertFalse(stage_dir.exists())

    def test_resume_refuses_changed_completed_publisher_and_preserves_bound_files(self):
        fixture = self.project
        for drift in ("independent-registration", "missing-registration"):
            with self.subTest(drift=drift):
                workspace = fixture / drift
                workspace.mkdir()
                self.project = workspace / "consumer"
                self.project.mkdir()
                publisher = workspace / "publisher"
                publisher.mkdir()
                instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                                       publisher_branch="stable", engine_version="0.1.0")

                def pause(root, fd, **options):
                    registered = instance._register_consumer_at(root, fd, **options)
                    if not options.get("dry_run"):
                        self.assertEqual(registered["outcome"], "created")
                        raise ContractError("FIXTURE_PAUSE", "stop after publisher registration")
                    return registered

                with patch.object(cli, "distribution_version", return_value="0.1.0"):
                    status, plan = self.invoke("--publisher", str(publisher), command="plan")
                    self.assertEqual(status, 0, plan)
                    options = ("--publisher", str(publisher), "--expect-plan-sha256", plan["result"]["planSha256"])
                    with patch.object(consumer_init, "_register_consumer_at", side_effect=pause):
                        status, held = self.invoke(*options, command="apply")
                    self.assertEqual(status, 1, held)
                    self.assertTrue(held["result"]["journalRetained"])
                    if drift == "independent-registration":
                        other = workspace / "other"
                        other.mkdir()
                        consumer_init.init_homebrew_consumer(
                            other, DESTINATIONS, VERSION, consumer_id="other", name="Other",
                            repository="Example/other", summary="Independent CLI", license_expression="MIT",
                            license_files=["LICENSE"], command="other", python_constraint=">=3.11",
                            distribution="other-cli", package="other-cli", destination="kfa-homebrew-tap",
                        )
                        registered = instance.register_consumer(
                            publisher, consumer_id="other", project=other, destinations=DESTINATIONS,
                            destination_id="kfa-homebrew-tap", package_id="cli", version_provider=lambda: "0.1.0",
                        )
                        self.assertEqual(registered["outcome"], "created")
                    else:
                        (publisher / instance._registration_path("notes")).unlink()

                    def snapshot():
                        return {p: (p.read_bytes(), p.stat().st_ino) for root in (self.project, publisher)
                                for p in root.rglob("*") if p.is_file()}

                    before = snapshot()
                    journal = publisher / consumer_init.ONBOARDING_RECORD
                    self.assertIn(journal, before)
                    status, rejected = self.invoke(*options, "--resume", command="apply")
                    self.assertEqual(status, 1, rejected)
                    expected = ("CONSUMER_APPLY_BINDING_CHANGED" if drift == "independent-registration"
                                else "CONSUMER_PLAN_PUBLISHER")
                    self.assertEqual(rejected["error"]["code"], expected)
                    self.assertEqual(snapshot(), before)

    def test_legacy_resume_retains_the_primary_failure_and_loose_residue(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        binding = publisher / consumer_init.ONBOARDING_RECORD
        real_link, real_unlink = os.link, os.unlink

        def fail_link(name, target, **options):
            if name.startswith(".rs9-instance-upgrade-") and target == "project.toml":
                raise ContractError("FIXTURE_PRIMARY", "injected consumer link failure")
            return real_link(name, target, **options)

        def fail_cleanup(name, *args, **options):
            if name.startswith(".rs9-instance-upgrade-"):
                raise PermissionError("injected legacy staging cleanup failure")
            return real_unlink(name, *args, **options)

        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, plan = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, plan)
            args = ("--publisher", str(publisher), "--expect-plan-sha256", plan["result"]["planSha256"])
            with patch.object(consumer_init, "_initialize_directory",
                              side_effect=ContractError("FIXTURE_PAUSE", "stop at binding")):
                status, stopped = self.invoke(*args, command="apply")
            self.assertEqual(status, 1, stopped)
            record = json.loads(binding.read_bytes())
            record["schema"] = consumer_init._ONBOARDING_SCHEMA
            record.pop("staging")
            for root in (self.project, publisher):
                stage_dir, = root.glob(f"{consumer_init._ONBOARDING_STAGE_PREFIX}*")
                stage_dir.rmdir()
            binding.write_bytes(consumer_init.canonical(record))

            with patch.object(os, "link", side_effect=fail_link), patch.object(os, "unlink", side_effect=fail_cleanup):
                status, held = self.invoke(*args, "--resume", command="apply")
            self.assertEqual(status, 1, held)
            self.assertEqual(held["error"]["code"], "FIXTURE_PRIMARY")
            self.assertEqual((held["result"]["consumerEffect"], held["result"]["publisherEffect"]),
                             ("uncertain", "pending"))
            self.assertTrue(held["result"]["cleanupPending"])
            self.assertTrue(held["result"]["journalRetained"])
            residue, = self.project.glob(".rs9-instance-upgrade-*")
            retained = residue.read_bytes(), residue.stat().st_ino, binding.read_bytes()
            status, refused = self.invoke(*args, "--resume", command="apply")
            self.assertEqual(status, 1, refused)
            self.assertEqual(refused["error"]["code"], "CONSUMER_APPLY_STAGE_PENDING")
            self.assertEqual((residue.read_bytes(), residue.stat().st_ino, binding.read_bytes()), retained)

    def test_apply_distinguishes_stage_directory_failure_from_post_unlink_sync(self):
        fixture = self.project
        for fault in ("stage-removal", "journal-sync"):
            with self.subTest(fault=fault):
                workspace = fixture / fault
                workspace.mkdir()
                self.project = workspace / "consumer"
                self.project.mkdir()
                publisher = workspace / "publisher"
                publisher.mkdir()
                instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                                       publisher_branch="stable", engine_version="0.1.0")
                publisher_info = publisher.stat()
                binding = publisher / consumer_init.ONBOARDING_RECORD
                real_rmdir, real_unlink, real_fsync = os.rmdir, os.unlink, os.fsync
                unlinked = False

                def rmdir(name, *args, **options):
                    fd = options.get("dir_fd")
                    if (fault == "stage-removal" and fd is not None and os.path.samestat(os.fstat(fd), publisher_info)
                            and name.startswith(consumer_init._ONBOARDING_STAGE_PREFIX)):
                        raise PermissionError("injected publisher staging directory failure")
                    return real_rmdir(name, *args, **options)

                def unlink(name, *args, **options):
                    nonlocal unlinked
                    value = real_unlink(name, *args, **options)
                    if name == consumer_init.ONBOARDING_RECORD:
                        unlinked = True
                    return value

                def fsync(fd):
                    if fault == "journal-sync" and unlinked and os.path.samestat(os.fstat(fd), publisher_info):
                        raise OSError("injected final publisher sync failure")
                    return real_fsync(fd)

                with patch.object(cli, "distribution_version", return_value="0.1.0"):
                    status, plan = self.invoke("--publisher", str(publisher), command="plan")
                    self.assertEqual(status, 0, plan)
                    args = ("--publisher", str(publisher), "--expect-plan-sha256", plan["result"]["planSha256"])
                    with patch.object(os, "rmdir", side_effect=rmdir), patch.object(os, "unlink", side_effect=unlink), \
                            patch.object(os, "fsync", side_effect=fsync):
                        status, held = self.invoke(*args, command="apply")
                    self.assertEqual(status, 1, held)
                    self.assertEqual(held["error"]["code"], "CONSUMER_APPLY_IO")
                    self.assertEqual((held["result"]["consumerEffect"], held["result"]["publisherEffect"]),
                                     ("completed", "completed"))
                    self.assertEqual(held["result"]["journalRetained"], binding.exists())
                    if fault == "stage-removal":
                        self.assertTrue(binding.exists())
                        self.assertTrue(held["result"]["cleanupPending"])
                        self.assertFalse(list(self.project.glob(f"{consumer_init._ONBOARDING_STAGE_PREFIX}*")))
                        stage_dir, = publisher.glob(f"{consumer_init._ONBOARDING_STAGE_PREFIX}*")
                        self.assertEqual(list(stage_dir.iterdir()), [])
                        status, result = self.invoke(*args, "--resume", command="apply")
                        self.assertEqual(status, 0, result)
                        self.assertEqual(result["result"]["outcome"], "reconciled")
                    else:
                        self.assertFalse(binding.exists())
                        self.assertNotIn("cleanupPending", held["result"])
                        status, fresh = self.invoke("--publisher", str(publisher), command="plan")
                        self.assertEqual(status, 0, fresh)
                        status, result = self.invoke("--publisher", str(publisher), "--expect-plan-sha256",
                                                     fresh["result"]["planSha256"], command="apply")
                        self.assertEqual(status, 0, result)
                        self.assertEqual(result["result"]["outcome"], "noop")

    def test_resumes_only_its_own_publisher_transaction_marker(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        self.project = self.project / "consumer"
        self.project.mkdir()
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        marker = publisher / instance.TRANSACTION_FILE
        journal = publisher / consumer_init.ONBOARDING_RECORD
        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, before = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, before)
            args = ("--publisher", str(publisher), "--expect-plan-sha256", before["result"]["planSha256"])
            with patch.object(instance, "_atomic_replace_control",
                              side_effect=ContractError("FIXTURE_PAUSE", "stop before replacing publisher state")):
                status, held = self.invoke(*args, command="apply")
            self.assertEqual(status, 1, held)
            self.assertTrue(held["result"]["journalRetained"])
            original_marker = marker.read_bytes()
            operation = json.loads(journal.read_bytes())["operationId"]
            self.assertEqual(json.loads(original_marker)["onboarding_operation_id"], operation)
            self.assertFalse(list(publisher.glob(".rs9-instance-upgrade-*")))
            options = dict(consumer_id="notes", project=self.project, destinations=DESTINATIONS,
                           destination_id="kfa-homebrew-tap", package_id="cli", version_provider=lambda: "0.1.0")
            self.assertEqual(instance.register_consumer(publisher, dry_run=True, **options)["outcome"], "interrupted")
            with patch.object(instance, "_publisher_stage", side_effect=AssertionError("foreign writer staged input")):
                self.assertEqual(instance.register_consumer(publisher, **options)["outcome"], "interrupted")
            self.assertEqual(marker.read_bytes(), original_marker)
            foreign_id = "0" * 32 if operation != "0" * 32 else "1" * 32
            foreign = instance.canonical({**json.loads(original_marker), "onboarding_operation_id": foreign_id})
            marker.write_bytes(foreign)
            status, rejected = self.invoke(*args, "--resume", command="apply")
            self.assertEqual(status, 1, rejected)
            self.assertEqual(marker.read_bytes(), foreign)
            self.assertTrue(journal.exists())
            marker.write_bytes(original_marker)
            status, recovered = self.invoke(*args, "--resume", command="apply")
            self.assertEqual(status, 0, recovered)
            self.assertEqual(recovered["result"]["outcome"], "resumed")
            self.assertFalse(marker.exists())
            self.assertFalse(journal.exists())

    def test_publisher_registration_uses_the_held_staging_descriptor(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        status, result = self.invoke()
        self.assertEqual(status, 0, result)
        instance.init_instance(publisher, instance_id="notes-publisher", publisher_repository="Example/dist",
                               publisher_branch="stable", engine_version="0.1.0")
        staging = publisher / "stage"
        staging.mkdir(mode=0o700)
        operation = "a" * 32
        options = dict(consumer_id="notes", project=self.project, destinations=DESTINATIONS,
                       destination_id="kfa-homebrew-tap", package_id="cli", version_provider=lambda: "0.1.0")
        original_replace = instance._atomic_replace_control
        replaced = []

        def inspect_at_replace(root_fd, stage_file, relative, predecessor, *, staging_fd):
            # Every staged name has moved out of the publisher root. The
            # registration and marker are hard links to separate staged roles.
            self.assertFalse(list(publisher.glob(".rs9-instance-upgrade-*")))
            roles = (instance._registration_path("notes"), instance.STATE_FILE, instance.TRANSACTION_FILE)
            self.assertEqual(set(os.listdir(staging_fd)), {f"stage-{sha256(role.encode()).hexdigest()}"
                                                         for role in roles})
            self.assertEqual(os.stat(stage_file, dir_fd=staging_fd).st_mode & 0o777, 0o644)
            replaced.append(relative)
            return original_replace(root_fd, stage_file, relative, predecessor, staging_fd=staging_fd)

        publisher_fd = instance._open_root(publisher)
        self.addCleanup(os.close, publisher_fd)
        instance._lock_local_writer(publisher_fd)
        staging_fd = instance._open_root(staging)
        self.addCleanup(os.close, staging_fd)
        with self.assertRaises(ContractError) as rejected:
            instance._register_consumer_at(publisher, publisher_fd, writer_locked=True,
                                           staging_fd=staging_fd, **options)
        self.assertEqual(rejected.exception.code, "OUTPUT_CONFINEMENT")
        staging.chmod(0o755)
        with self.assertRaises(ContractError) as rejected:
            instance._register_consumer_at(publisher, publisher_fd, writer_locked=True,
                                           staging_fd=staging_fd, onboarding_operation_id=operation, **options)
        self.assertEqual(rejected.exception.code, "OUTPUT_CONFINEMENT")
        staging.chmod(0o700)
        with patch.object(instance, "_atomic_replace_control", side_effect=inspect_at_replace):
            registered = instance._register_consumer_at(
                publisher, publisher_fd, writer_locked=True, staging_fd=staging_fd,
                onboarding_operation_id=operation, **options,
            )
        self.assertEqual(registered["outcome"], "created")
        self.assertEqual(replaced, [instance.STATE_FILE])
        self.assertFalse(os.listdir(staging_fd))
        self.assertFalse((publisher / instance.TRANSACTION_FILE).exists())
        self.assertEqual(instance._register_consumer_at(publisher, publisher_fd, writer_locked=True,
                                                        dry_run=True, **options)["outcome"], "noop")

    def test_preview_create_and_exact_noop(self):
        status, body = self.invoke("--dry-run")
        self.assertEqual(status, 0, body)
        preview = body["result"]
        self.assertEqual(preview["outcome"], "would-create")
        self.assertEqual(set(self.project.iterdir()), {self.readme})
        status, body = self.invoke()
        self.assertEqual(status, 0, body)
        result = body["result"]
        self.assertEqual(result["outcome"], "created")
        self.assertEqual(result["files"], preview["files"])
        self.assertEqual(result["remoteStatus"], "unknown")
        self.assertFalse(result["qualified"])
        self.assertFalse(result["publicationEnabled"])
        before = {name: (self.project / name).stat().st_ino for name in result["files"]}
        for name, digest in result["files"].items():
            self.assertEqual(sha256((self.project / name).read_bytes()).hexdigest(), digest)
        intent = json.loads(normalize(self.project, DESTINATIONS, VERSION))
        self.assertEqual(intent["tag"], "v1.2.3")
        self.assertEqual([a["name"] for a in intent["assets"]],
                         ["notes_cli-1.2.3.tar.gz", "notes_cli-1.2.3-py3-none-any.whl"])
        self.assertEqual(intent["checks"][0]["argv"], ["notes", "--version"])
        self.assertEqual(intent["checks"][0]["expect-stdout-contains"], VERSION)
        self.assertEqual(intent["project"]["summary"], 'Concise "notes" CLI')
        status, body = self.invoke()
        self.assertEqual(status, 0, body)
        self.assertEqual(body["result"]["outcome"], "unchanged")
        self.assertEqual(before, {name: (self.project / name).stat().st_ino for name in result["files"]})
        self.assertEqual(self.readme.read_text(), "Existing content\n")

    def test_registration_uses_the_generated_contract(self):
        status, body = self.invoke()
        self.assertEqual(status, 0, body)
        publisher = self.project / "publisher"
        publisher.mkdir()
        instance.init_instance(publisher, instance_id="testing-publisher",
                               publisher_repository="Example/publisher", publisher_branch="stable",
                               engine_version="0.1.0")
        result = instance.register_consumer(
            publisher, consumer_id="notes", project=self.project, destinations=DESTINATIONS,
            destination_id="kfa-homebrew-tap", package_id="cli", version_provider=lambda: "0.1.0",
        )
        self.assertEqual(result["outcome"], "created")

    def test_local_plan_before_init_and_after_registration(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        instance.init_instance(publisher, instance_id="testing-publisher",
                               publisher_repository="Example/publisher", publisher_branch="stable",
                               engine_version="0.1.0")

        def fingerprint():
            return {p.relative_to(self.project): (p.stat().st_ino, p.read_bytes() if p.is_file() else None)
                    for p in self.project.rglob("*")}

        def plan():
            before = fingerprint()
            with patch.object(cli, "distribution_version", return_value="0.1.0"):
                status, body = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 0, body)
            self.assertEqual(before, fingerprint())
            self.assertNotIn(str(self.project), json.dumps(body))
            return body["result"]

        proposed = plan()
        self.assertEqual(proposed, plan())
        self.assertFalse((self.project / ".rs9").exists())
        self.assertEqual(proposed["consumer"]["outcome"], "would-create")
        self.assertEqual(proposed["publisher"]["outcome"], "ready")
        self.assertEqual(proposed["publisher"]["repository"], "Example/publisher")
        self.assertEqual(proposed["publisher"]["branch"], "stable")
        digest = instance.record_sha256({key: value for key, value in proposed.items() if key != "planSha256"})
        self.assertEqual(proposed["planSha256"], digest)
        self.assertEqual(proposed["remoteState"], "unknown")
        self.assertFalse(proposed["qualified"])
        self.assertFalse(proposed["publicationEnabled"])

        self.assertEqual(self.invoke()[0], 0)
        initialized = plan()
        self.assertEqual(initialized["consumer"]["outcome"], "unchanged")
        self.assertEqual(proposed["consumer"]["intent"], initialized["consumer"]["intent"])
        self.assertEqual(proposed["publisher"], initialized["publisher"])

        missing = self.project / ".rs9" / "homebrew.toml"
        missing.unlink()
        partial = plan()
        self.assertEqual(partial["consumer"]["outcome"], "would-resume")
        self.assertEqual([".rs9/homebrew.toml"], partial["consumer"]["missingFiles"])
        self.assertEqual(self.invoke("--resume")[0], 0)

        target = initialized["consumer"]["intent"]["targets"][0]
        instance.register_consumer(
            publisher, consumer_id="notes", project=self.project, destinations=DESTINATIONS,
            destination_id=target["destination"], package_id=target["package"],
            version_provider=lambda: "0.1.0",
            expected_plan_sha256=initialized["publisher"]["reviewSha256"],
        )
        completed = plan()
        self.assertEqual(completed["consumer"]["outcome"], "unchanged")
        self.assertEqual(completed["publisher"]["outcome"], "noop")
        self.assertNotEqual(proposed["planSha256"], completed["planSha256"])

    def test_local_plan_refuses_unsafe_or_conflicting_inputs(self):
        publisher = self.project / "publisher"
        publisher.mkdir()
        instance.init_instance(publisher, instance_id="testing-publisher",
                               publisher_repository="Example/publisher", publisher_branch="stable",
                               engine_version="0.1.0")
        original_manifest = (publisher / instance.INSTANCE_FILE).read_bytes()
        with patch.object(cli, "distribution_version", return_value="0.1.0"):
            status, body = self.invoke("--publisher", str(publisher), command="plan", destination="unknown-tap")
            self.assertEqual(status, 1, body)
            self.assertFalse((self.project / ".rs9").exists())

            self.assertEqual(self.invoke()[0], 0)
            contract = self.project / ".rs9" / "project.toml"
            changed = contract.read_bytes() + b"\n# unrelated edit\n"
            contract.write_bytes(changed)
            status, body = self.invoke("--publisher", str(publisher), command="plan")
            self.assertEqual(status, 1, body)
            self.assertEqual(body["error"]["code"], "CONSUMER_INIT_DRIFT")
            self.assertEqual(contract.read_bytes(), changed)

            alias = self.project / "publisher-link"
            alias.symlink_to(publisher, target_is_directory=True)
            status, body = self.invoke("--publisher", str(alias), command="plan")
            self.assertEqual(status, 1, body)
            self.assertEqual(body["error"]["code"], "SYMLINK_REJECTED")
            self.assertEqual((publisher / instance.INSTANCE_FILE).read_bytes(), original_manifest)

    def test_invalid_destination_preserves_project(self):
        status, body = self.invoke(destination="unknown-tap")
        self.assertEqual(status, 1, body)
        self.assertEqual(set(self.project.iterdir()), {self.readme})

    def test_existing_directory_and_symbolic_link_are_refused(self):
        contract = self.project / ".rs9"
        contract.mkdir()
        status, body = self.invoke()
        self.assertEqual(status, 1, body)
        self.assertEqual(list(contract.iterdir()), [])
        contract.rmdir()
        other = self.project / "other"
        other.mkdir()
        contract.symlink_to(other, target_is_directory=True)
        status, body = self.invoke()
        self.assertEqual(status, 1, body)
        self.assertTrue(contract.is_symlink())
        self.assertEqual(list(other.iterdir()), [])

    def test_edit_is_preserved_on_refusal(self):
        status, body = self.invoke()
        self.assertEqual(status, 0, body)
        project = self.project / ".rs9/project.toml"
        edited = project.read_bytes() + b"\n# local note\n"
        project.write_bytes(edited)
        status, body = self.invoke("--resume")
        self.assertEqual(status, 1, body)
        self.assertEqual(body["error"]["code"], "CONSUMER_INIT_DRIFT")
        self.assertEqual(project.read_bytes(), edited)

    def test_failure_resumes_only_an_exact_partial_contract(self):
        link = os.link
        calls = 0

        def interrupt(source, target, **options):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("fixture failure")
            link(source, target, **options)

        with patch("rs9.consumer_init.os.link", side_effect=interrupt):
            status, body = self.invoke()
        self.assertEqual(status, 1, body)
        contract = self.project / ".rs9"
        self.assertEqual(set(self.project.iterdir()), {self.readme, contract})
        original = contract / "project.toml"
        self.assertEqual(set(contract.iterdir()), {original})
        inode = original.stat().st_ino
        status, body = self.invoke()
        self.assertEqual(status, 1, body)
        self.assertEqual(body["error"]["code"], "CONSUMER_INIT_PARTIAL")
        status, body = self.invoke("--resume", "--dry-run")
        self.assertEqual(status, 0, body)
        self.assertEqual(body["result"]["outcome"], "would-resume")
        self.assertEqual(set(contract.iterdir()), {original})
        status, body = self.invoke("--resume")
        self.assertEqual(status, 0, body)
        self.assertEqual(body["result"]["outcome"], "resumed")
        self.assertEqual(original.stat().st_ino, inode)
        self.assertEqual({p.name for p in contract.iterdir()},
                         {"project.toml", "releases.toml", "homebrew.toml"})

    def test_generated_contract_must_fit_the_noop_reader(self):
        status, body = self.invoke(name="x" * instance.MAX_FILE_BYTES)
        self.assertEqual(status, 1, body)
        self.assertEqual(body["error"]["code"], "CONSUMER_INIT_SIZE")
        self.assertEqual(set(self.project.iterdir()), {self.readme})

    def test_resume_refuses_unexpected_entries(self):
        contract = self.project / ".rs9"
        contract.mkdir()
        foreign = contract / "notes.txt"
        foreign.write_text("keep me")
        status, body = self.invoke("--resume")
        self.assertEqual(status, 1, body)
        self.assertEqual(body["error"]["code"], "CONSUMER_INIT_DRIFT")
        self.assertEqual(set(contract.iterdir()), {foreign})
        self.assertEqual(foreign.read_text(), "keep me")
