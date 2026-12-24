"""Re-derive tenant intent from authenticated tagged ``.rs9/`` bytes.

Naming a file's digest does not show that an intent came from that file. This
module repeats the normalization and compares the results (ADR 0023).
"""
from rs9.errors import ContractError
from rs9.normalizer import normalize_tagged_configuration
from rs9.project import load_project_files
from rs9.scratch import canonical
from rs9.security import validate_version_string

DESTINATIONS = "destinations.toml"


def _refuse(message, rule):
    raise ContractError("RELEASE_CONFIG_DERIVATION", message, details={"rule": rule})


def version_from_tag(files, tag):
    """Recover the version from the tag through the tagged template only."""
    template = load_project_files(files)["releases.toml"]["release"]["tag"]
    # The release validator guarantees exactly one placeholder.
    prefix, suffix = template.split("{version}")
    if (not isinstance(tag, str) or not tag.startswith(prefix) or not tag.endswith(suffix)
            or len(tag) <= len(prefix) + len(suffix)):
        _refuse("Release tag does not match the tagged template", "tag-template")
    version = tag[len(prefix):len(tag) - len(suffix)]
    validate_version_string(version)
    return version


def tagged_publications(files):
    """Return the tenant-owned part of every publication in the tagged files."""
    rows = []
    for filename, document in load_project_files(files).items():
        if filename in ("project.toml", "releases.toml"):
            continue
        packages = {package["id"]: package for package in document["packages"]}
        for publication in document.get("publish", []):
            package = packages[publication["package"]]
            rows.append((filename[:-len(".toml")], package["id"], package["name"],
                         publication["destination"], frozenset(package["assets"])))
    return rows


def _check_targets(files, targets, *, routed):
    """Bind targets to tagged publications; routing facts stay the operator's.

    Mode, status, platforms and URLs come from the operator's destinations file,
    which is outside the release, so tagged bytes cannot confirm them.
    """
    if not isinstance(targets, list) or any(not isinstance(row, dict) for row in targets):
        _refuse("Intent targets must be a list of tables", "targets")
    expected = {row[:4]: row[4] for row in tagged_publications(files)} if routed else {}
    observed = [tuple(row.get(key) for key in ("adapter", "package", "name", "destination")) for row in targets]
    if any(not isinstance(value, str) for row in observed for value in row):
        _refuse("Intent targets must name a tagged publication", "targets")
    if len(observed) != len(set(observed)) or set(observed) != set(expected):
        _refuse("Intent targets differ from the tagged publications", "targets")
    for identity, row in zip(observed, targets):
        assets = row.get("assets")
        if (not isinstance(assets, list) or not assets or any(not isinstance(item, str) for item in assets)
                or not set(assets) <= expected[identity]):
            _refuse("Intent target assets differ from the tagged package", "target-assets")


def require_derived_intent(files, tag, intent):
    """Require ``intent`` to equal the normalization of ``files`` at ``tag``.

    ``files`` maps bare ``.rs9`` filenames to bytes that the caller has already
    authenticated. Returns the re-derived intent, which has no targets.
    """
    derived = normalize_tagged_configuration(files, version_from_tag(files, tag))
    if not isinstance(intent, dict) or not isinstance(intent.get("evidence"), dict):
        _refuse("Intent must record its configuration inputs", "inputs")
    inputs = intent["evidence"].get("inputs")
    if not isinstance(inputs, list) or any(not isinstance(row, dict) for row in inputs):
        _refuse("Intent must record its configuration inputs", "inputs")
    routing = [row for row in inputs if row.get("filename") == DESTINATIONS]
    if len(routing) > 1:
        _refuse("Intent names more than one destinations file", "inputs")
    comparable = {**intent, "targets": [],
                  "evidence": {**intent["evidence"], "inputs": [row for row in inputs if row not in routing]}}
    try:
        same = canonical(comparable) == canonical(derived)  # Python equality would accept True for 1.
    except (TypeError, ValueError):
        same = False
    if not same:
        _refuse("Intent differs from the tagged configuration", "intent")
    _check_targets(files, intent.get("targets"), routed=bool(routing))
    return derived
