"""Authenticate pinned releases from their own tagged ``.rs9/`` files (ADR 0023).

This is intake only. A passing result grants no publication, qualification or
destination authority, and nothing here writes to a registry.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import quote

from rs9.archives import inspect_archive
from rs9.bootstrap import require_configuration_authority
from rs9.constants import ALLOWED_PROJECT_FILES
from rs9.destinations import load_destinations
from rs9.errors import ContractError
from rs9.evidence_profile_roles import PROFILE_ROLES
from rs9.github import PublicClient
from rs9.normalizer import normalize_documents
from rs9.operator import assert_release_expectations
from rs9.product_classes import JS_LIBRARY, get_product_class, require_class_contract
from rs9.profiles import _npm_packument_url, capture_supplemental, evaluate_profile, selection_for_intent
from rs9.project import load_project_files
from rs9.records import record_sha256
from rs9.release_core import authenticate_release, authenticated_record_hash, capture_release, json_evidence, read_evidence
from rs9.releases import safe_tag
from rs9.scratch import ConfinedWriter, canonical, physical_directory
from rs9.security import validate_repository, validate_safe_basename, validate_slug, validate_version_string
from rs9.tagged_configuration import version_from_tag

SCHEMA = "rs9.tagged-release-expectations.v1alpha1"
EXPECTATIONS = "operators/theme-forge-tagged-202612/expectations.json"
CONFIGURATION_LIMIT = 256 * 1024
NON_CLAIMS = {"publication_authorized": False, "native_qualified": False,
              "npm_publication_observed": False, "legal_resolution": False}
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_PROJECT_KEYS = {"project", "product_class", "evidence_profile", "version", "repository", "repository_id",
                 "tag", "tag_object", "release_id", "commit", "tree", "immutable", "published_at",
                 "contains_rs9", "truncated", "assets"}


def _invalid():
    raise ContractError("TAGGED_EXPECTATIONS", "Tagged release expectations are invalid")


def _positive(value):
    return type(value) is int and value > 0


def _unique(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        _invalid()
    return dict(pairs)


def _validate_project(row):
    if type(row) is not dict or set(row) != _PROJECT_KEYS:
        _invalid()
    validate_slug(row["project"])
    validate_repository(row["repository"])
    safe_tag(row["tag"])
    validate_version_string(row["version"])
    if (row["product_class"] != get_product_class(row["project"]) or row["evidence_profile"] not in PROFILE_ROLES
            or not _positive(row["repository_id"]) or not _positive(row["release_id"])
            or any(type(row[key]) is not str or not _HEX40.fullmatch(row[key]) for key in ("commit", "tree", "tag_object"))
            or type(row["immutable"]) is not bool or type(row["published_at"]) is not str
            or row["contains_rs9"] is not True or row["truncated"] is not False
            or type(row["assets"]) is not list or not row["assets"]):
        _invalid()
    for asset in row["assets"]:
        if type(asset) is not dict or set(asset) != {"id", "name", "size", "sha256"}:
            _invalid()
        validate_safe_basename(asset["name"])
        if (not _positive(asset["id"]) or not _positive(asset["size"])
                or type(asset["sha256"]) is not str or not _HEX64.fullmatch(asset["sha256"])):
            _invalid()
    if len({asset["name"] for asset in row["assets"]}) != len(row["assets"]):
        _invalid()


def load_expectations(data):
    """Parse reviewed pins. They select a release; they never vouch for its bytes."""
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
        if type(document) is not dict or set(document) != {"schema", "projects"} or document["schema"] != SCHEMA:
            _invalid()
        rows = document["projects"]
        if type(rows) is not list or not 1 <= len(rows) <= 64:
            _invalid()
        for row in rows:
            _validate_project(row)
        if any(len({row[key] for row in rows}) != len(rows) for key in ("project", "repository")):
            _invalid()
        return rows
    except (ContractError, AttributeError, KeyError, TypeError, ValueError):
        _invalid()


def fetch_tagged_configuration(expected, client):
    """Read the pinned commit's ``.rs9/`` blobs so that a selection can be built.

    These bytes are provisional. ``require_configuration_authority`` derives the
    intent again from the authenticated capture before anything relies on it.
    """
    base = "https://api.github.com/repos/" + expected["repository"]
    tree = client.json(base + "/git/trees/" + expected["tree"] + "?recursive=1", request_class="github-api")
    if not isinstance(tree, dict) or tree.get("sha") != expected["tree"] or tree.get("truncated") is not False:
        raise ContractError("TREE_MISMATCH", "Complete pinned tree evidence required")
    files = {}
    for entry in tree.get("tree", []):
        path = entry.get("path", "")
        if not path.startswith(".rs9/"):
            continue
        name = path[len(".rs9/"):]
        if name not in ALLOWED_PROJECT_FILES or entry.get("type") != "blob" or entry.get("mode") != "100644":
            raise ContractError("UNKNOWN_FILE", "Unknown or non-regular configuration entry")
        data = client.get("https://raw.githubusercontent.com/" + expected["repository"] + "/" + expected["commit"]
                          + "/" + quote(path, safe="/"), request_class="github-source", limit=CONFIGURATION_LIMIT)
        if hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest() != entry.get("sha"):
            raise ContractError("SOURCE_BLOB_MISMATCH", "Tagged configuration differs from its tree blob")
        files[name] = data
    return files


def derive_intent(files, tag, destinations):
    """Normalize tagged bytes with the operator's destinations file."""
    tenant_hashes, routing_hashes = {}, {}
    version = version_from_tag(files, tag)
    documents = load_project_files(files, input_hashes=tenant_hashes)
    routing = load_destinations(destinations, input_hashes=routing_hashes)
    return normalize_documents(documents, routing, version, tenant_hashes, routing_hashes)


def _wrapper_unpublished(output, version, client):
    """True only if npm's own record of the package lacks this exact version."""
    name = json_evidence(output, "source/package.json")["name"]
    packument = client.json(_npm_packument_url(name), request_class="npm-packument")
    return (isinstance(packument, dict) and packument.get("name") == name
            and isinstance(packument.get("versions"), dict) and version not in packument["versions"])


def _bind_expectations(capture, intent, expected):
    if (intent["project"]["id"] != expected["project"] or intent["version"] != expected["version"]
            or intent["release"].get("evidence", {}).get("profile") != expected["evidence_profile"]):
        raise ContractError("TAGGED_RELEASE_MISMATCH", "Tagged configuration differs from the admitted project")
    assert_release_expectations(capture, expected)
    if capture.record["tag"]["tag_objects"] != [expected["tag_object"]]:
        raise ContractError("TAGGED_RELEASE_MISMATCH", "One pinned annotated tag object required")
    # assert_release_expectations checks the pinned rows; also refuse unpinned ones.
    if {row["name"] for row in capture.record["assets"]} != {row["name"] for row in expected["assets"]}:
        raise ContractError("TAGGED_RELEASE_MISMATCH", "Every selected release asset must be pinned")


def _packaged_metadata(capture):
    """Return package.json as npm would read it from the authenticated tarball."""
    packaged = []

    def visitor(path, data, mode):
        if path == "package/package.json":
            packaged.append(data)
    (identity, path), = capture.archives.items()
    if inspect_archive(path, {}, command_policy="npm-package-bin", on_file=visitor) != capture.manifests[identity]:
        raise ContractError("INPUT_CHANGED", "Archive changed after core authentication")
    return json.loads(packaged[0])


def _bind_package(capture, intent, product_class, package):
    """Bind an evaluated npm package to its tagged targets and product class."""
    if any(row["name"] != package["name"] for row in intent["targets"] if row["adapter"] == "npm"):
        raise ContractError("PACKAGE_IDENTITY", "Tagged npm publication names a different package")
    if product_class == JS_LIBRARY:
        # npm also installs every file in directories.bin as a command.
        directories = _packaged_metadata(capture).get("directories")
        if package["undeclared_bins"] or (isinstance(directories, dict) and "bin" in directories):
            raise ContractError("PRODUCT_CLASS", "A library package must not install commands",
                                details={"packaging_class": product_class})


def run_tagged_intake(expected, output, destinations, *, client=None):
    """Capture, authenticate and evaluate one admitted release into empty scratch."""
    client = client or PublicClient()
    output = physical_directory(output)
    if any(output.iterdir()):
        raise ContractError("OUTPUT_NOT_EMPTY", "Fresh intake scratch must be empty")
    stage = "configuration"
    try:
        intent = derive_intent(fetch_tagged_configuration(expected, client), expected["tag"], destinations)
        product_class = require_class_contract(intent)
        selection = selection_for_intent(intent, include_configuration=True)
        stage = "capture"
        capture_release(selection, output, client=client)
        stage = "core-authenticate"
        capture = authenticate_release(selection, output)
        require_configuration_authority(capture, intent)
        stage = "expectations"
        _bind_expectations(capture, intent, expected)
        stage, pending, profile = "supplemental", [], None
        try:
            capture_supplemental(intent, output, client, core_authenticated=True)
        except ContractError as error:
            if error.code != "NPM_IDENTITY" or not _wrapper_unpublished(output, intent["version"], client):
                raise
            pending.append("npm-wrapper-unpublished")
        stage = "profile"
        if not pending:
            profile = evaluate_profile(capture, expected["evidence_profile"], intent)
            if "package" in profile["sections"]:
                _bind_package(capture, intent, product_class, profile["sections"]["package"])
    except ContractError as error:
        raise error.with_details(project=expected["project"], stage=stage) from None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise ContractError("INVALID_EVIDENCE", "Fetched evidence does not satisfy its schema",
                            details={"project": expected["project"], "stage": stage}) from None
    result = {"schema": "rs9.tagged-intake.v1alpha1", "project": expected["project"], "product_class": product_class,
              "status": "pending" if pending else "authenticated", "pending": pending,
              "intent_sha256": record_sha256(intent), "release_record": capture.record,
              "release_record_sha256": authenticated_record_hash(capture), "profile_result": profile,
              "profile_result_sha256": record_sha256(profile) if profile is not None else None,
              "targets": intent["targets"], "non_claims": dict(NON_CLAIMS)}
    (output / "summary").mkdir()
    with ConfinedWriter(output / "summary") as writer:
        writer.write("tagged-intake.json", canonical(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Authenticate admitted releases from tagged .rs9 files; publishes nothing")
    parser.add_argument("--repository", default=".")
    parser.add_argument("--destinations", required=True)
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--project", action="append", help="admitted project ID; repeatable, default all")
    args = parser.parse_args(argv)
    try:
        rows = load_expectations(read_evidence(physical_directory(args.repository), EXPECTATIONS, 512 * 1024))
        selected = set(args.project or [row["project"] for row in rows])
        if not selected <= {row["project"] for row in rows}:
            raise ContractError("TAGGED_EXPECTATIONS", "Project is not admitted")
        scratch = physical_directory(args.scratch)
    except (ContractError, OSError) as error:
        print("refused: " + getattr(error, "code", "INPUT_UNREADABLE"))
        return 2
    status = 0
    for row in rows:
        if row["project"] not in selected:
            continue
        try:
            target = scratch / row["project"]
            target.mkdir()
            result = run_tagged_intake(row, target, Path(args.destinations))
            print(row["project"] + ": " + result["status"] + "".join(" " + item for item in result["pending"]))
            if result["pending"]:
                status = max(status, 1)
        except (ContractError, OSError) as error:
            details = " " + json.dumps(error.details, sort_keys=True) if isinstance(error, ContractError) else ""
            print(row["project"] + ": refused " + getattr(error, "code", "OUTPUT_CONFINEMENT") + details)
            status = 2
    return status


if __name__ == "__main__":
    raise SystemExit(main())
