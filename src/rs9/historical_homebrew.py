"""Read-only observation for the approved, pre-contract RS9 0.1.0 release."""

from __future__ import annotations

import json
from pathlib import Path

from rs9.errors import ContractError
from rs9.github_reader import _git_blob_sha
from rs9.instance import record_sha256
from rs9.normalizer import normalize
from rs9.python_cli_release import verify_homebrew_plan_evidence
from rs9.release_core import digest, json_evidence, read_evidence


REPOSITORY = "Knowledge-Forge-AI/release-starport-9"
VERSION = "0.1.0"
RELEASE_RECORD = "537568f82b57949fec92dbf3cb4b8e1d115f258d0c652983b0eb6f471939cda1"
TAG_TREE = "10174d0f555688a9a4afefae7040f6fadacbbdd8"
TREE_LISTING = "e073b3cd304aabae6e13002bc65997aed7a30b9d44ff2ab043cd19bae5c7f853"
CONTRACT_COMMIT = "a010c4a473f0ddbdc1d460f50731e529ab80675c"
NORMALIZED_INTENT = "04739d99f86292d59a3a884d891e2b401861c09235c546f7ed0eb9cb106fae05"
TAP_REPOSITORY = "Knowledge-Forge-AI/homebrew-tap"
TAP_COMMIT = "f6a8de00d391d3f198064ab260ecce0455c35daf"
TAP_BLOB = "0a8c309372cb6bc5280b2164491d3c1fd7f8bd19"
FORMULA_SHA256 = "5d5913d27a82a2d1f33719360182894c8278b3f7fb63d7c4559c975278549126"


def _require_match(condition: bool) -> None:
    if not condition:
        raise ContractError("HISTORICAL_HOMEBREW_MISMATCH", "The approved RS9 0.1.0 historical binding does not match")


def _verify_precontract_tree(evidence: Path) -> None:
    tree = json_evidence(evidence, "api/tree.json")
    try:
        rows = sorted((item["path"], item["mode"], item["type"], item["sha"]) for item in tree["tree"])
        listing = json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        _require_match(tree["sha"] == TAG_TREE and tree["truncated"] is False and digest(listing) == TREE_LISTING)
    except (KeyError, TypeError, ValueError):
        raise ContractError("HISTORICAL_HOMEBREW_MISMATCH", "The approved RS9 0.1.0 tree does not match") from None


def observe_historical_homebrew(*, project: Path, destinations: Path, evidence: Path, formula: Path) -> dict:
    """Match retained public evidence to one fixed release and formula without writing state."""
    intent = json.loads(normalize(project, destinations, VERSION))
    _require_match(record_sha256(intent) == NORMALIZED_INTENT)

    observed = verify_homebrew_plan_evidence(intent, evidence)
    release = observed["receipt"]
    _require_match(release["releaseRecordSha256"] == RELEASE_RECORD)
    _verify_precontract_tree(evidence)

    body = read_evidence(formula.parent, formula.name, limit=1492)
    _require_match(digest(body) == FORMULA_SHA256 and _git_blob_sha(body) == TAP_BLOB)

    return {
        "schema": "rs9.historical-homebrew-observation.v1alpha1",
        "status": "match",
        "repository": REPOSITORY,
        "repositoryId": 1402549560,
        "releaseId": 450791743,
        "tag": "v" + VERSION,
        "tagCommit": release["tagCommit"],
        "tagTree": TAG_TREE,
        "releaseRecordSha256": RELEASE_RECORD,
        "assets": observed["assets"],
        "contractCommit": CONTRACT_COMMIT,
        "contractInputs": intent["evidence"]["inputs"],
        "normalizedIntentSha256": NORMALIZED_INTENT,
        "formula": {"path": "Formula/release-starport-9.rb", "repository": TAP_REPOSITORY,
                    "commit": TAP_COMMIT, "blob": TAP_BLOB, "sha256": FORMULA_SHA256},
        "taggedConsumerContractVerified": False,
        "remoteState": "unknown",
        "publicationAuthority": False,
        "publicationEnabled": False,
    }
