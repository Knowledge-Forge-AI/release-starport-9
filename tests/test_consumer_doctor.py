"""Read-only onboarding observations from the installed CLI surface."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rs9 import cli, github_cli, instance
from rs9.errors import ContractError


ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "examples/theme-forge/theme-forge-nebular-fusion"
DESTINATIONS = ROOT / "examples/destinations.example.toml"
VERSION = "0.1.0"


class ConsumerDoctorTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="rs9-consumer-doctor-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.publisher = root / "publisher"
        self.publisher.mkdir()
        self.project = root / "consumer"
        shutil.copytree(PROJECT, self.project)
        instance.init_instance(
            self.publisher, instance_id="notes-publisher", publisher_repository="Example/notes",
            publisher_branch="stable", engine_version=VERSION,
        )
        self.registration = {
            "consumer_id": "nebular",
            "project": self.project,
            "destinations": DESTINATIONS,
            "destination_id": "kfa-homebrew-tap",
            "package_id": "main",
        }

    def fingerprint(self):
        return {
            item.relative_to(self.publisher): (item.stat().st_ino, item.read_bytes())
            for item in self.publisher.rglob("*") if item.is_file()
        }

    def doctor(self, *options: str):
        argv = ["--json", "consumer", "doctor", str(self.project),
                "--publisher", str(self.publisher), "--id", "nebular",
                "--destinations", str(DESTINATIONS), "--destination", "kfa-homebrew-tap",
                "--package", "main", *options]
        output, errors = io.StringIO(), io.StringIO()
        with (contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
              patch.object(cli, "distribution_version", return_value=VERSION)):
            status = cli.main(argv)
        return status, json.loads(output.getvalue() or errors.getvalue())

    def register(self):
        return instance.register_consumer(self.publisher, **self.registration, version_provider=lambda: VERSION)

    def test_pending_exact_and_drift_are_read_only(self):
        with patch.object(github_cli, "observe_consumer_registration_github_cli") as remote:
            before = self.fingerprint()
            status, output = self.doctor("--engine-wheel", "unneeded.whl")
            self.assertEqual(status, 0, output)
            self.assertEqual(output["result"]["localRegistration"], "pending")
            self.assertEqual(output["result"]["remote"]["registration"], "unknown")
            self.assertEqual(before, self.fingerprint())
            self.assertEqual(self.register()["outcome"], "created")
            before = self.fingerprint()
            status, output = self.doctor()
            self.assertEqual(status, 0, output)
            self.assertEqual(output["result"]["localRegistration"], "exact")
            for key in ("qualified", "publicationEnabled", "publicationAuthority"):
                self.assertFalse(output["result"][key])
            project_file = self.project / ".rs9/project.toml"
            project_file.write_bytes(project_file.read_bytes() + b"\n")
            status, output = self.doctor("--engine-wheel", "unneeded.whl")
            self.assertEqual(status, 0, output)
            self.assertEqual(output["result"]["localRegistration"], "drift")
            self.assertEqual(before, self.fingerprint())
            remote.assert_not_called()

    def test_remote_result_is_bound_to_exact_local_registration(self):
        self.register()
        before = self.fingerprint()
        observation = {"registration": "exact", "publisherOutcome": "noop", "commit": "a" * 40, "observedAt": None}
        with patch.object(github_cli, "observe_consumer_registration_github_cli", return_value=observation) as remote:
            status, body = self.doctor("--engine-wheel", "verified.whl")
            self.assertEqual(status, 0, body)
            self.assertEqual(body["result"]["remote"], observation)
            self.assertEqual(remote.call_args.kwargs["consumer_id"], "nebular")
            self.assertRegex(remote.call_args.kwargs["registration_sha256"], r"^[a-f0-9]{64}$")
            self.assertEqual(self.fingerprint(), before)

            def change_inputs(*_args, **_kwargs):
                file = self.project / ".rs9/project.toml"
                file.write_bytes(file.read_bytes() + b"\n")
                return observation

            remote.side_effect = change_inputs
            status, body = self.doctor("--engine-wheel", "verified.whl")
            self.assertEqual(status, 1, body)
            self.assertIn("CONSUMER_DOCTOR_CHANGED", json.dumps(body))
            self.assertEqual(self.fingerprint(), before)

    def test_interrupted_registration_is_reported_without_resuming(self):
        with patch.object(instance, "_atomic_replace_control", side_effect=RuntimeError("interrupt")):
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                self.register()
        before = self.fingerprint()
        with patch.object(github_cli, "observe_consumer_registration_github_cli") as remote:
            status, body = self.doctor("--engine-wheel", "unneeded.whl")
        self.assertEqual(status, 0, body)
        self.assertEqual(body["result"]["localRegistration"], "resume-required")
        self.assertEqual(body["result"]["pendingTransaction"]["consumer_id"], "nebular")
        self.assertEqual(body["result"]["remote"]["registration"], "unknown")
        self.assertEqual(before, self.fingerprint())
        remote.assert_not_called()

    def test_remote_projection_keeps_unknown_and_checks_local_hash(self):
        desired_sha = "a" * 64
        path = instance._registration_path("nebular")
        row = {"path": path, "desired_sha256": desired_sha, "action": "unknown",
               "observed": {"state": "present"}}
        plan = {"files": [row], "local": {"instance_id": "notes-publisher", "manifest_sha256": "c" * 64},
                "instance": {"id": "notes-publisher", "repository": "Example/notes", "branch": "stable"},
                "outcome": "bootstrap-required", "commit": "b" * 40, "observed_at": None}
        args = {"engine_wheel": "bound.whl", "instance_id": "notes-publisher",
                "publisher_manifest_sha256": "c" * 64,
                "consumer_id": "nebular", "registration_sha256": desired_sha}
        with (patch.object(github_cli, "_binding_for", return_value={}),
              patch.object(github_cli, "_read_instance_plan", return_value=plan)):
            result = github_cli.observe_consumer_registration_github_cli(str(self.publisher), **args)
            self.assertEqual(result["registration"], "unknown")
            row.update(action="blocked", observed={"state": "missing"})
            result = github_cli.observe_consumer_registration_github_cli(str(self.publisher), **args)
            self.assertEqual(result["registration"], "missing")
            with self.assertRaisesRegex(ContractError, "CONSUMER_DOCTOR_CHANGED"):
                github_cli.observe_consumer_registration_github_cli(
                    str(self.publisher), **(args | {"publisher_manifest_sha256": "z" * 64}),
                )
            row["desired_sha256"] = "d" * 64
            with self.assertRaisesRegex(ContractError, "CONSUMER_DOCTOR_CHANGED"):
                github_cli.observe_consumer_registration_github_cli(str(self.publisher), **args)
