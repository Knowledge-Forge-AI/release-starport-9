"""Tagged ``.rs9/`` ingestion: re-derivation, pins, product classes and refusals."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rs9 import tagged_intake
from rs9.bootstrap import require_configuration_authority
from rs9.errors import ContractError
from rs9.product_classes import (ALL_PACKAGING_CLASSES, JS_LIBRARY, PRODUCT_PACKAGING_CLASSES, get_product_class,
                                 is_js_library, is_native_product, is_pure_js_cli, require_class_contract,
                                 supported_architectures)
from rs9.profiles import capture_supplemental, selection_for_intent
from rs9.release_core import authenticate_release, capture_release, validate_selection
from rs9.scratch import canonical
from rs9.tagged_configuration import require_derived_intent, version_from_tag
from rs9.tagged_intake import derive_intent, load_expectations, run_tagged_intake
from tests.tagged_release_fixtures import command_line, configuration, library

ROOT = Path(__file__).resolve().parents[1]
DESTINATIONS = ROOT / "examples/destinations.example.toml"


class Scratch(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def refuses(self, code, function, *args, rule=None, **kwargs):
        with self.assertRaises(ContractError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        if rule is not None:
            self.assertEqual(caught.exception.details.get("rule"), rule)
        return caught.exception

    def run_release(self, release, name="out", *, change=None):
        expected, client = release.build()
        if change is not None:
            change(expected, client)
        output = self.root / name
        output.mkdir()
        return run_tagged_intake(expected, output, DESTINATIONS, client=client)


class IntakeTests(Scratch):
    def test_library_without_commands_is_authenticated(self):
        result = self.run_release(library())
        self.assertEqual((result["status"], result["product_class"]), ("authenticated", "js-library"))
        self.assertEqual(result["profile_result"]["sections"]["package"]["commands"], [])
        self.assertEqual([row["destination"] for row in result["targets"]], ["npm"])
        self.assertFalse(any(result["non_claims"].values()))
        self.assertEqual((self.root / "out/summary/tagged-intake.json").read_bytes(), canonical(result))

    def test_command_line_package_is_authenticated(self):
        result = self.run_release(command_line())
        self.assertEqual([row["name"] for row in result["profile_result"]["sections"]["package"]["commands"]], ["tfsl"])

    def test_every_pin_is_enforced(self):
        def pin(key, value):
            return lambda expected, client: expected.__setitem__(key, value)
        cases = {"repository_id": 13, "release_id": 35, "published_at": "2026-12-21T00:00:00Z", "immutable": True}
        for key, value in cases.items():
            with self.subTest(key):
                self.refuses("LIVE1_RELEASE_MISMATCH", self.run_release, library(), key, change=pin(key, value))
        for key, value in {"tag_object": "d" * 40, "version": "9.9.9", "evidence_profile": "npm-root-receipt-archive.v1alpha1",
                           "project": "theme-forge-solar-sail"}.items():
            with self.subTest(key):
                self.refuses("TAGGED_RELEASE_MISMATCH", self.run_release, library(), key, change=pin(key, value))
        for index, (key, value) in enumerate((("id", 99), ("sha256", "0" * 64), ("size", 1))):
            with self.subTest(asset=key):
                self.refuses("LIVE1_RELEASE_MISMATCH", self.run_release, library(), "asset" + str(index),
                             change=lambda expected, client: expected["assets"][0].__setitem__(key, value))
        self.refuses("TAGGED_RELEASE_MISMATCH", self.run_release, library(), "unpinned",
                     change=lambda expected, client: expected["assets"].pop())

    def test_moved_tag_is_refused(self):
        def move(expected, client):
            url = next(url for url in client.routes if "/git/tags/" in url)
            client.routes[url] = canonical({"sha": "c" * 40, "object": {"type": "commit", "sha": "e" * 40}})
            client.routes[url.replace("/git/tags/" + "c" * 40, "/git/commits/" + "e" * 40)] = canonical(
                {"sha": "e" * 40, "tree": {"sha": "b" * 40}})
            for path in [path for path in client.routes if "raw.githubusercontent.com" in path]:
                client.routes[path.replace("a" * 40, "e" * 40)] = client.routes[path]
        self.refuses("LIVE1_RELEASE_MISMATCH", self.run_release, library(), change=move)

    def test_configuration_fetch_is_bound_to_the_tree(self):
        def altered(expected, client):
            url = next(url for url in client.routes if url.endswith(".rs9/npm.toml"))
            client.routes[url] += b"\n"
        self.refuses("SOURCE_BLOB_MISMATCH", self.run_release, library(), "altered", change=altered)
        executable = library()
        executable.config_mode = "100755"
        self.refuses("UNKNOWN_FILE", self.run_release, executable, "mode")
        extra = library()
        extra.files["extra.toml"] = b""
        self.refuses("UNKNOWN_FILE", self.run_release, extra, "extra")
        missing = library()
        del missing.files["project.toml"]
        self.refuses("MISSING_REQUIRED_FILE", self.run_release, missing, "missing")

        def truncated(expected, client):
            url = next(url for url in client.routes if "/git/trees/" in url)
            client.routes[url] = canonical({**json.loads(client.routes[url]), "truncated": True})
        self.refuses("TREE_MISMATCH", self.run_release, library(), "truncated", change=truncated)

    def test_old_destination_name_is_refused(self):
        release = library()
        release.files["npm.toml"] = release.files["npm.toml"].replace(b'destination = "npm"', b'destination = "npmjs"')
        self.refuses("UNKNOWN_REFERENCE", self.run_release, release)

    def test_nonempty_scratch_is_refused(self):
        expected, client = library().build()
        (self.root / "stale").write_bytes(b"")
        self.refuses("OUTPUT_NOT_EMPTY", run_tagged_intake, expected, self.root, DESTINATIONS, client=client)

    def test_library_that_installs_a_command_is_refused(self):
        release = library()
        release.package["bin"] = {"surprise": "./package.json"}
        self.refuses("PRODUCT_CLASS", self.run_release, release)
        directory = library()
        directory.package["directories"] = {"bin": "./tools"}
        self.refuses("PRODUCT_CLASS", self.run_release, directory, "directory")
        harmless = library()
        harmless.package["directories"] = {"doc": "./docs"}
        self.assertEqual(self.run_release(harmless, "harmless")["status"], "authenticated")

    def test_publication_must_name_the_packaged_package(self):
        for index, release in enumerate((library(), command_line())):
            with self.subTest(release.project):
                release.files["npm.toml"] = release.files["npm.toml"].replace(
                    ("/" + release.project).encode(), b"/some-other-package")
                self.refuses("PACKAGE_IDENTITY", self.run_release, release, str(index))

    def test_malformed_evidence_refuses_one_release_without_a_crash(self):
        def edit(marker, change):
            def apply(expected, client):
                url = next(url for url in client.routes if marker in url)
                document = json.loads(client.routes[url])
                change(document)
                client.routes[url] = canonical(document)
            return apply
        cases = {"configuration": edit("/git/trees/", lambda row: row["tree"].insert(0, None)),
                 "capture": edit("/releases/tags/", lambda row: row.pop("assets"))}
        for stage, change in cases.items():
            with self.subTest(stage):
                error = self.refuses("INVALID_EVIDENCE", self.run_release, library(), stage, change=change)
                self.assertEqual(error.details, {"project": "theme-forge-odysseus", "stage": stage})
        nameless = library()
        with patch.object(tagged_intake, "capture_supplemental", side_effect=ContractError("NPM_IDENTITY", "Tagged npm name required")), \
                patch.object(tagged_intake, "json_evidence", return_value={}):
            error = self.refuses("INVALID_EVIDENCE", self.run_release, nameless, "nameless")
        self.assertEqual(error.details["stage"], "supplemental")

    def test_only_a_wrapper_missing_from_npm_is_pending(self):
        npm = "https://registry.npmjs.org/@knowledge-forge-ai%2Ftheme-forge-odysseus"
        name = "@knowledge-forge-ai/theme-forge-odysseus"

        def desktop_check(intent, output, client, **kwargs):
            raise ContractError("NPM_IDENTITY", "Synthetic npm refusal")

        def serve(packument):
            return lambda expected, client: client.routes.__setitem__(npm, canonical(packument))
        with patch.object(tagged_intake, "capture_supplemental", desktop_check):
            result = self.run_release(library(), "absent", change=serve({"name": name, "versions": {"0.0.1": {}}}))
            self.assertEqual((result["status"], result["pending"]), ("pending", ["npm-wrapper-unpublished"]))
            self.assertIsNone(result["profile_result"])
            for label, packument in (("malformed-version", {"name": name, "versions": {"1.2.3": {}}}),
                                     ("wrong-name", {"name": "other", "versions": {}}), ("no-versions", {"name": name})):
                with self.subTest(label):
                    self.refuses("NPM_IDENTITY", self.run_release, library(), label, change=serve(packument))
            self.refuses("FETCH_FAILED", self.run_release, library(), "unreachable")

    def test_supplemental_capture_ignores_package_profiles(self):
        files = library().files
        self.assertIsNone(capture_supplemental(derive_intent(files, "v1.2.3", DESTINATIONS), self.root, None))


class DerivationTests(Scratch):
    def setUp(self):
        super().setUp()
        self.files = command_line().files
        self.intent = derive_intent(self.files, "v1.2.3", DESTINATIONS)

    def test_faithful_intent_is_accepted_with_and_without_routing(self):
        derived = require_derived_intent(self.files, "v1.2.3", self.intent)
        self.assertEqual(derived["targets"], [])
        self.assertEqual(require_derived_intent(self.files, "v1.2.3", derived), derived)

    def test_edited_intent_with_correct_digests_is_refused(self):
        def edit(path, value):
            changed = copy.deepcopy(self.intent)
            table = changed
            for key in path[:-1]:
                table = table[key]
            table[path[-1]] = value
            return changed
        for path, value in ((("project", "repository"), "Example/other"), (("project", "name"), "Other"),
                            (("release", "prerelease"), "allow"), (("commands",), []), (("version",), "1.2.4"),
                            (("assets", 0, "commands", "tfsl"), "package/other.js"), (("license", "expression"), "MIT"),
                            (("runtime", "kind"), "native"), (("extra",), 1),
                            (("release", "evidence", "assets", 0, "checksum_covered"), False)):
            with self.subTest(path):
                self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3",
                             edit(path, value), rule="intent")

    def test_boolean_is_not_accepted_for_an_integer(self):
        self.files["project.toml"] += b'[[checks]]\nid = "v"\nargv = ["tfsl"]\nrequires-display = false\nexpect-exit = 1\n'
        intent = derive_intent(self.files, "v1.2.3", DESTINATIONS)
        intent["checks"][0]["expect-exit"] = True
        self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3", intent, rule="intent")

    def test_targets_are_bound_to_tagged_publications(self):
        for key, value in (("name", "@knowledge-forge-ai/other"), ("destination", "pypi"), ("adapter", "pypi"),
                           ("package", "other"), ("name", None)):
            with self.subTest(key):
                changed = copy.deepcopy(self.intent)
                changed["targets"][0][key] = value
                self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3", changed, rule="targets")
        for targets in ([], self.intent["targets"] * 2, None, ["npm"]):
            with self.subTest(targets=targets):
                self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3",
                             {**self.intent, "targets": targets}, rule="targets")
        for assets in ([], ["unknown"], None, [1]):
            with self.subTest(assets=assets):
                changed = copy.deepcopy(self.intent)
                changed["targets"][0]["assets"] = assets
                self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3", changed, rule="target-assets")

    def test_targets_need_a_recorded_destinations_file(self):
        changed = copy.deepcopy(self.intent)
        inputs = changed["evidence"]["inputs"]
        changed["evidence"]["inputs"] = [row for row in inputs if row["filename"] != "destinations.toml"]
        self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3", changed, rule="targets")
        changed["evidence"]["inputs"] = inputs + [row for row in inputs if row["filename"] == "destinations.toml"]
        self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3", changed, rule="inputs")
        for broken in (None, {}, {"inputs": None}, {"inputs": ["project.toml"]}):
            self.refuses("RELEASE_CONFIG_DERIVATION", require_derived_intent, self.files, "v1.2.3",
                         {**self.intent, "evidence": broken}, rule="inputs")

    def test_version_comes_from_the_tagged_template(self):
        self.assertEqual(version_from_tag(self.files, "v2.0.0-rc.1"), "2.0.0-rc.1")
        for tag in ("1.2.3", "v", "release-1.2.3", None):
            with self.subTest(tag):
                self.refuses("RELEASE_CONFIG_DERIVATION", version_from_tag, self.files, tag, rule="tag-template")

    def test_authority_gate_rederives_authenticated_bytes(self):
        expected, client = command_line().build()
        selection = selection_for_intent(self.intent, include_configuration=True)
        capture_release(selection, self.root, client=client)
        capture = authenticate_release(selection, self.root)
        require_configuration_authority(capture, self.intent)
        changed = copy.deepcopy(self.intent)
        changed["project"]["summary"] = "Edited, although every input digest is still correct"
        self.refuses("RELEASE_CONFIG_DERIVATION", require_configuration_authority, capture, changed, rule="intent")

    def test_selection_that_differs_from_the_configuration_is_refused(self):
        expected, client = command_line().build()
        selection = {**selection_for_intent(self.intent, include_configuration=True), "limits": {"members": 10}}
        capture_release(selection, self.root, client=client)
        self.refuses("RELEASE_CONFIG_DERIVATION", require_configuration_authority,
                     authenticate_release(selection, self.root), self.intent, rule="selection")


class SelectionTests(Scratch):
    def test_npm_tarball_selects_a_tar_container_only_for_npm_profiles(self):
        intent = derive_intent(command_line().files, "v1.2.3", DESTINATIONS)
        selection = selection_for_intent(intent)
        validate_selection(selection)
        self.assertEqual(selection["payload_assets"][0]["format"], "tar.gz")
        self.assertEqual(intent["assets"][0]["format"], "npm-tarball")
        intent["release"]["evidence"] = {"profile": "tauri-desktop-archive.v1alpha1", "checksums": "SHA256SUMS",
            "assets": [{"role": role, "name": role} for role in ("npm-wrapper", "provenance", "sbom-spdx", "third-party-notices")]}
        self.refuses("UNSUPPORTED_ARCHIVE", validate_selection, selection_for_intent(intent))

    def test_other_registry_formats_stay_refused(self):
        intent = derive_intent(command_line().files, "v1.2.3", DESTINATIONS)
        for name in ("wheel", "sdist"):
            intent["assets"][0]["format"] = name
            self.refuses("UNSUPPORTED_ARCHIVE", validate_selection, selection_for_intent(intent))


class ProductClassTests(Scratch):
    def test_library_is_a_product_class_without_distribution_packages(self):
        self.assertEqual(get_product_class("theme-forge-odysseus"), JS_LIBRARY)
        self.assertTrue(is_js_library("theme-forge-odysseus"))
        self.assertFalse(is_pure_js_cli("theme-forge-odysseus") or is_native_product("theme-forge-odysseus"))
        self.assertNotIn(JS_LIBRARY, ALL_PACKAGING_CLASSES)
        for adapter in ("pypi", "nix", "pacman", "rpm", "dnf", "debian", "apt"):
            for generation in ("theme-forge-live1", "theme-forge-current-202610"):
                self.refuses("UNSUPPORTED_PLATFORM", supported_architectures, "theme-forge-odysseus", adapter, generation=generation)

    def test_library_contract(self):
        intent = derive_intent(library().files, "v1.2.3", DESTINATIONS)
        self.assertEqual(require_class_contract(intent), JS_LIBRARY)
        edits = (lambda row: row["commands"].append({"name": "x", "interface": "cli"}),
                 lambda row: row["checks"].append({"id": "x"}), lambda row: row.update(desktop={}),
                 lambda row: row["assets"][0].update(commands={"x": "package/x"}),
                 lambda row: row["assets"][0].update(launchers={"x": "package/x"}),
                 lambda row: row.pop("runtime"), lambda row: row["runtime"].update(kind="native"),
                 lambda row: row["release"].pop("evidence"),
                 lambda row: row["evidence"]["inputs"].append({"filename": "pypi.toml"}))
        for index, edit in enumerate(edits):
            with self.subTest(index):
                changed = copy.deepcopy(intent)
                edit(changed)
                self.refuses("PRODUCT_CLASS", require_class_contract, changed)

    def test_command_products_need_commands_and_only_desktop_products_a_desktop(self):
        files = configuration("theme-forge-stellar-loom")
        self.refuses("PRODUCT_CLASS", require_class_contract, derive_intent(files, "v1.2.3", DESTINATIONS))
        intent = derive_intent(command_line().files, "v1.2.3", DESTINATIONS)
        self.refuses("PRODUCT_CLASS", require_class_contract, {**intent, "desktop": {}})
        intent["project"]["id"] = "theme-forge-nebular-fusion"
        self.refuses("PRODUCT_CLASS", require_class_contract, intent)


class ExpectationTests(Scratch):
    def test_committed_admissions(self):
        rows = load_expectations((ROOT / tagged_intake.EXPECTATIONS).read_bytes())
        self.assertEqual({row["project"]: row["version"] for row in rows},
                         {"theme-forge-odysseus": "0.1.0", "theme-forge-solar-sail": "0.4.0", "theme-forge-stellar-loom": "0.6.0",
                          "theme-forge-stellar-burst": "0.8.0", "theme-forge-nebular-fusion": "0.9.0"})
        self.assertEqual({row["project"] for row in rows}, set(PRODUCT_PACKAGING_CLASSES))
        for row in rows:
            self.assertEqual(row["product_class"], get_product_class(row["project"]))
        self.assertFalse(any("raster" in asset["name"] for row in rows for asset in row["assets"]))

    def test_malformed_expectations_are_refused(self):
        expected, _ = library().build()
        document = {"schema": tagged_intake.SCHEMA, "projects": [expected]}
        self.assertEqual(load_expectations(canonical(document)), [expected])
        edits = (lambda d: d.update(schema="other"), lambda d: d.update(extra=1), lambda d: d.update(projects=[]),
                 lambda d: d["projects"].append(copy.deepcopy(expected)), lambda d: d["projects"][0].pop("tree"),
                 lambda d: d["projects"][0].update(extra=1), lambda d: d["projects"][0].update(contains_rs9=False),
                 lambda d: d["projects"][0].update(truncated=True), lambda d: d["projects"][0].update(commit="A" * 40),
                 lambda d: d["projects"][0].update(release_id=True), lambda d: d["projects"][0].update(product_class="pure-js-cli"),
                 lambda d: d["projects"][0].update(project="unknown"), lambda d: d["projects"][0].update(evidence_profile="other"),
                 lambda d: d["projects"][0].update(assets=[]), lambda d: d["projects"][0]["assets"][0].update(name="../x"),
                 lambda d: d["projects"][0]["assets"][0].update(sha256="0"), lambda d: d["projects"][0]["assets"][0].update(size=0),
                 lambda d: d["projects"][0]["assets"].append(copy.deepcopy(expected["assets"][0])))
        for index, edit in enumerate(edits):
            with self.subTest(index):
                changed = copy.deepcopy(document)
                edit(changed)
                self.refuses("TAGGED_EXPECTATIONS", load_expectations, canonical(changed))
        for raw in (b"\xff", b"[]", b'{"schema": 1, "schema": 2}'):
            self.refuses("TAGGED_EXPECTATIONS", load_expectations, raw)

    def test_command_reports_status_without_fetching_unadmitted_projects(self):
        arguments = ["--repository", str(ROOT), "--destinations", str(DESTINATIONS), "--scratch", str(self.root)]

        def run(*extra, outcome=None):
            text = io.StringIO()
            with patch.object(tagged_intake, "run_tagged_intake", side_effect=outcome) as intake, contextlib.redirect_stdout(text):
                return tagged_intake.main([*arguments, *extra]), text.getvalue(), intake.call_count
        self.assertEqual(run("--project", "unknown"), (2, "refused: TAGGED_EXPECTATIONS\n", 0))
        passed = [{"status": "authenticated", "pending": []}]
        self.assertEqual(run("--project", "theme-forge-odysseus", outcome=passed), (0, "theme-forge-odysseus: authenticated\n", 1))
        waiting = [{"status": "pending", "pending": ["npm-wrapper-unpublished"]}]
        self.assertEqual(run("--project", "theme-forge-nebular-fusion", outcome=waiting),
                         (1, "theme-forge-nebular-fusion: pending npm-wrapper-unpublished\n", 1))
        status, text, _ = run("--project", "theme-forge-solar-sail", outcome=ContractError("TAG_MISMATCH", "x"))
        self.assertEqual((status, text), (2, "theme-forge-solar-sail: refused TAG_MISMATCH {}\n"))


if __name__ == "__main__":
    unittest.main()
