"""Verify that a create plan refreshes repository absence before writing."""
import tempfile
import unittest
from pathlib import Path

from rs9 import instance, instance_provision, provision_cli


class RepositoryRead:
    def __init__(self, status, payload):
        self.status = status
        self.payload = payload
        self.calls = []

    def read_repository(self, repository):
        self.calls.append(repository)
        return {"status": self.status, "payload": self.payload}


class RefusedCreate:
    def __init__(self):
        self.creates = []

    def create_repository(self, name):
        self.creates.append(name)
        raise OSError("synthetic response loss")


class ProvisionRefreshTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.repository = "Knowledge-Forge-AI/rs9-refresh-fixture"
        instance.init_instance(
            self.root, instance_id="refresh-fixture", publisher_repository=self.repository,
            publisher_branch="stable-fixture", engine_version="0.1.0",
        )
        source = provision_cli._source_from_local(self.root, {"version": "0.1.0", "artifact_sha256": "a" * 64})
        observed = instance_provision.observe(source, RepositoryRead(404, {}), operation_id="first-read")
        self.plan = instance_provision.plan(source, observed, operation_id="create-fixture")
        self.assertEqual(self.plan["decision"], "create")

    def test_stale_absence_holds_before_journal_or_create(self):
        journal = self.root / ".rs9-instance/provision"
        examples = [
            (403, {}, "repository-read-unknown"),
            (503, {}, "repository-read-unknown"),
            (404, None, "repository-response-malformed"),
            (200, {}, "repository-response-malformed"),
            (200, {"full_name": self.repository, "private": True, "node_id": ""},
             "repository-identity-conflict"),
            (200, {"full_name": "Knowledge-Forge-AI/rs9-other-fixture", "private": True,
                   "node_id": "R_fixture"}, "repository-identity-conflict"),
            (200, {"full_name": self.repository, "private": False, "node_id": "R_fixture"},
             "repository-visibility-conflict"),
            (200, {"full_name": self.repository, "private": True, "node_id": "R_fixture",
                   "default_branch": "main"}, "repository-appeared"),
        ]
        for status, payload, reason in examples:
            with self.subTest(status=status, reason=reason):
                reader = RepositoryRead(status, payload)
                writer = RefusedCreate()
                result = instance_provision.apply(
                    self.root, self.plan, reader=reader, writer=writer,
                    handoff=lambda *a, **kw: self.fail("unexpected handoff"),
                )
                self.assertEqual(reader.calls, [self.repository])
                self.assertEqual(writer.creates, [])
                self.assertEqual(result["decision"], "held")
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["effects"]["repository"], "not-attempted")
                self.assertIsNone(result["journal_sha256"])
                self.assertFalse(list(journal.glob("*.json")))

    def test_reconfirmed_absence_permits_one_create_and_never_replays_it(self):
        reader = RepositoryRead(404, {})
        writer = RefusedCreate()
        options = dict(reader=reader, writer=writer, handoff=lambda *a, **kw: self.fail("unexpected handoff"))
        first = instance_provision.apply(self.root, self.plan, **options)
        self.assertEqual(first["reason"], "repository-create-response-lost")
        self.assertEqual(first["effects"]["repository"], "unknown")
        self.assertIsNotNone(first["journal_sha256"])
        repeated = instance_provision.apply(self.root, self.plan, **options)
        self.assertEqual(repeated["reason"], "operation-blocked")
        self.assertEqual(reader.calls, [self.repository])
        self.assertEqual(writer.creates, ["rs9-refresh-fixture"])
