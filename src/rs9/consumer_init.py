"""Render and initialize one offline Python Homebrew consumer contract."""
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from typing import NoReturn
import re
import stat
from tempfile import TemporaryDirectory
from uuid import uuid4

from rs9.errors import ContractError
from rs9.instance import (
    INSTANCE_FILE,
    MAX_FILE_BYTES,
    STATE_FILE,
    _clear_bound_stage,
    _inspect_file,
    _load_consumer,
    _load_manifest,
    _lock_local_writer,
    _open_root,
    _read_file,
    _register_consumer_at,
    _registration_path,
    _registration_review_digest,
    _render_state,
    _reject_parent_components,
    _stage_upgrade_file,
    _validate_input_file,
    _validate_root,
    _validate_sha,
    _write_stage_file,
    canonical,
    record_sha256,
)
from rs9.normalizer import normalize


def _documents(*, consumer_id, name, repository, summary, license_expression,
               license_files, command, python_constraint, distribution, package, destination):
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", distribution):
        raise ContractError("INVALID_CONFIG", "Distribution must use its canonical Python package name")
    stem = distribution.replace("-", "_")

    def quote(value):
        return json.dumps(value, ensure_ascii=False)

    project = f'''schema = "rs9.project.v1alpha1"

[project]
id = {quote(consumer_id)}
name = {quote(name)}
repository = {quote(repository)}
summary = {quote(summary)}

[license]
expression = {quote(license_expression)}
source = "tagged-repository"
files = {quote(license_files)}

[runtime]
kind = "python"
constraint = {quote(python_constraint)}

[[commands]]
name = {quote(command)}
interface = "cli"

[[checks]]
id = "version"
argv = [{quote(command)}, "--version"]
requires-display = false
expect-stdout-contains = "{{version}}"
'''
    releases = f'''schema = "rs9.releases.v1alpha1"

[release]
tag = "v{{version}}"
prerelease = "reject"

[[assets]]
id = "cli-wheel"
name = "{stem}-{{version}}-py3-none-any.whl"
format = "wheel"
platforms = ["any"]
commands = {{}}

[[assets]]
id = "cli-sdist"
name = "{stem}-{{version}}.tar.gz"
format = "sdist"
platforms = ["any"]
commands = {{}}
'''
    homebrew = f'''schema = "rs9.homebrew.v1alpha1"

[[packages]]
id = "cli"
name = {quote(package)}
assets = ["cli-wheel", "cli-sdist"]

[[publish]]
package = "cli"
destination = {quote(destination)}
'''
    return {
        "project.toml": project.encode(),
        "releases.toml": releases.encode(),
        "homebrew.toml": homebrew.encode(),
    }


def _open_contract(root_fd):
    try:
        return os.open(".rs9", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise ContractError("CONSUMER_INIT_CONFINEMENT", "Cannot open the consumer contract directory") from None


def _missing_documents(contract_fd, documents):
    entries = set(os.listdir(contract_fd))
    if entries - documents.keys() or any(
        _inspect_file(contract_fd, name).get("data") != documents[name] for name in entries
    ):
        raise ContractError("CONSUMER_INIT_DRIFT", "The existing consumer contract has different or unexpected files")
    return {name: data for name, data in documents.items() if name not in entries}


def _install_documents(contract_fd, documents, *, staging_fd=None, bound_stage=False, cleanup_pending=None):
    staging_fd = contract_fd if staging_fd is None else staging_fd
    for name, data in documents.items():
        # Link complete staged files without replacing an existing member.
        with _stage_upgrade_file(staging_fd, data, mode=0o644, role=f".rs9/{name}" if bound_stage else None,
                                 cleanup_pending=cleanup_pending) as staged:
            os.link(staged, name, src_dir_fd=staging_fd, dst_dir_fd=contract_fd, follow_symlinks=False)
        os.fsync(contract_fd)


def _initialize_directory(root_fd, documents, *, dry_run, resume, staging_fd=None, bound_stage=False,
                          cleanup_pending=None):
    if not dry_run:
        _lock_local_writer(root_fd)
    contract_fd = _open_contract(root_fd)
    if contract_fd is None:
        if dry_run:
            return "would-create"
        os.mkdir(".rs9", mode=0o755, dir_fd=root_fd)
        os.fsync(root_fd)
        contract_fd = _open_contract(root_fd)
        if contract_fd is None:
            raise ContractError("CONSUMER_INIT_CONFINEMENT", "The new consumer contract directory disappeared")
        try:
            _install_documents(contract_fd, documents, staging_fd=staging_fd, bound_stage=bound_stage,
                               cleanup_pending=cleanup_pending)
            return "created"
        finally:
            os.close(contract_fd)
    try:
        missing = _missing_documents(contract_fd, documents)
        if not missing:
            return "unchanged"
        if not resume:
            raise ContractError("CONSUMER_INIT_PARTIAL", "The exact partial contract is eligible for explicit resume")
        if dry_run:
            return "would-resume"
        _install_documents(contract_fd, missing, staging_fd=staging_fd, bound_stage=bound_stage,
                               cleanup_pending=cleanup_pending)
        return "resumed"
    finally:
        os.close(contract_fd)


def _project_root(project):
    _reject_parent_components(project)
    try:
        return _validate_root(project)
    except ContractError as error:
        raise ContractError(error.code, "Cannot admit the consumer project directory") from None


@contextmanager
def _open_onboarding_root(path: str | os.PathLike[str]) -> Iterator[tuple[int, tuple[tuple[int, int], ...]]]:
    _reject_parent_components(path)
    anchor, *components = Path(os.path.abspath(path)).parts
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    identities = []
    fd = None
    try:
        try:
            fd = os.open(anchor, flags)
            info = os.fstat(fd)
            identities.append((info.st_dev, info.st_ino))
            for component in components:
                child = os.open(component, flags, dir_fd=fd)
                old, fd = fd, child
                os.close(old)
                info = os.fstat(fd)
                identities.append((info.st_dev, info.st_ino))
        except OSError:
            raise ContractError("CONSUMER_APPLY_ROOT", "Cannot open onboarding root without following links") from None
        yield fd, tuple(identities)
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def _lock_onboarding_roots(
    consumer: str | os.PathLike[str], publisher: str | os.PathLike[str],
) -> Iterator[tuple[int, int]]:
    """Lock distinct roots and verify that the supplied ancestry still names them."""
    with _open_onboarding_root(consumer) as (consumer_fd, consumer_chain), \
         _open_onboarding_root(publisher) as (publisher_fd, publisher_chain):
        consumer_identity, publisher_identity = consumer_chain[-1], publisher_chain[-1]
        if consumer_identity in publisher_chain or publisher_identity in consumer_chain:
            raise ContractError("CONSUMER_APPLY_ROOT_OVERLAP", "Consumer and publisher roots must not overlap")
        for _, fd in sorted(((consumer_identity, consumer_fd), (publisher_identity, publisher_fd))):
            _lock_local_writer(fd)

        for path, admitted in ((consumer, consumer_chain), (publisher, publisher_chain)):
            try:
                with _open_onboarding_root(path) as (_, observed):
                    if observed == admitted:
                        continue
            except ContractError as error:
                if error.code != "CONSUMER_APPLY_ROOT":
                    raise
            raise ContractError("CONSUMER_APPLY_ROOT_CHANGED", "An onboarding root changed during lock acquisition")
        yield consumer_fd, publisher_fd


ONBOARDING_RECORD = ".rs9-onboarding.json"
_ONBOARDING_SCHEMA = "rs9.consumer-apply-binding.v1alpha1"
_ONBOARDING_STAGED_SCHEMA = "rs9.consumer-apply-binding.v2alpha1"
_ONBOARDING_STAGE_PREFIX = ".rs9-onboarding-stage-"
_ONBOARDING_RECORD_LIMIT = 16 * 1024


def _onboarding_root_identity(fd: int) -> list[int]:
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def _stage_directory_custody(root_fd, name, stage_fd):
    observed = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
    opened = os.fstat(stage_fd)
    if (not os.path.samestat(observed, opened) or not stat.S_ISDIR(opened.st_mode)
            or stat.S_IMODE(opened.st_mode) != 0o700 or opened.st_uid != os.getuid()
            or opened.st_dev != os.fstat(root_fd).st_dev):
        raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "The bound staging directory has unsafe custody")


@contextmanager
def _hold_stage_directory(root_fd, name, *, create=False, expected=None, allow_missing=False):
    stage_fd = None
    try:
        if create:
            os.mkdir(name, 0o700, dir_fd=root_fd)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            stage_fd = os.open(name, flags, dir_fd=root_fd)
        except FileNotFoundError:
            if not allow_missing:
                raise
        if stage_fd is not None:
            _stage_directory_custody(root_fd, name, stage_fd)
            if expected is not None and _onboarding_root_identity(stage_fd) != expected:
                raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "The bound staging directory was replaced")
            if create:
                os.fsync(root_fd)
    except (ContractError, OSError) as error:
        if stage_fd is not None:
            os.close(stage_fd)
        if isinstance(error, ContractError):
            raise
        raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "The bound staging directory is unavailable") from None
    try:
        yield stage_fd
    finally:
        if stage_fd is not None:
            os.close(stage_fd)


def _remove_stage_directory(root_fd, name, stage_fd):
    if stage_fd is not None:
        _stage_directory_custody(root_fd, name, stage_fd)
        os.rmdir(name, dir_fd=root_fd)
    os.fsync(root_fd)


def _binding_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _validate_onboarding_binding(record: object, consumer_fd: int, publisher_fd: int) -> bytes:
    def invalid() -> NoReturn:
        raise ContractError("CONSUMER_APPLY_BINDING_SCHEMA", "Onboarding binding has an invalid field")

    fields = {"schema", "operationId", "planSha256", "destinationsSha256", "consumerRoot",
              "publisherRoot", "consumerOutcome", "consumerFiles", "publisher"}
    if not isinstance(record, dict):
        invalid()
    schema = record.get("schema")
    if schema == _ONBOARDING_STAGED_SCHEMA:
        fields.add("staging")
        staging = record.get("staging")
        if not isinstance(staging, dict) or set(staging) != {"consumer", "publisher"}:
            invalid()
        for name, fd in (("consumer", consumer_fd), ("publisher", publisher_fd)):
            identity = staging[name]
            root = _onboarding_root_identity(fd)
            if (not isinstance(identity, list) or len(identity) != 2
                    or any(type(value) is not int or value < 0 for value in identity)
                    or identity[0] != root[0] or identity == root):
                invalid()
    elif schema != _ONBOARDING_SCHEMA:
        invalid()
    if set(record) != fields:
        invalid()
    identity = record["operationId"]
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{32}", identity) is None:
        invalid()
    if not all(_binding_digest(record[key]) for key in ("planSha256", "destinationsSha256")):
        invalid()
    for key, fd in (("consumerRoot", consumer_fd), ("publisherRoot", publisher_fd)):
        root = record[key]
        if not isinstance(root, list) or len(root) != 2 or any(type(value) is not int or value < 0 for value in root):
            invalid()
        if root != _onboarding_root_identity(fd):
            raise ContractError("CONSUMER_APPLY_BINDING_ROOT", "Onboarding binding names a different root identity")
    if record["consumerOutcome"] not in ("would-create", "would-resume", "unchanged"):
        invalid()
    files = record["consumerFiles"]
    if not isinstance(files, dict) or set(files) != {"project.toml", "releases.toml", "homebrew.toml"}:
        invalid()
    for row in files.values():
        if (not isinstance(row, dict) or set(row) != {"before", "after"}
                or not _binding_digest(row["after"]) or row["before"] not in (None, row["after"])):
            invalid()
    publisher = record["publisher"]
    expected = {"manifestSha256", "beforeStateSha256", "desiredStateSha256", "reviewSha256",
                "registrationSha256", "managedPreimagesSha256"}
    if not isinstance(publisher, dict) or set(publisher) != expected:
        invalid()
    if any(not _binding_digest(value) and not (key == "beforeStateSha256" and value is None)
           for key, value in publisher.items()):
        invalid()
    return canonical(record, validate=True)


def _binding_custody(info: os.stat_result) -> bool:
    return (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= _ONBOARDING_RECORD_LIMIT)


def _read_onboarding_binding(consumer_fd: int, publisher_fd: int) -> dict | None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(ONBOARDING_RECORD, flags, dir_fd=publisher_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise ContractError("CONSUMER_APPLY_BINDING_UNSAFE", "Cannot open the onboarding binding") from None
    try:
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not _binding_custody(before):
                raise ContractError("CONSUMER_APPLY_BINDING_UNSAFE", "Onboarding binding custody is unsafe")
            data = stream.read(_ONBOARDING_RECORD_LIMIT + 1)
            after = os.stat(ONBOARDING_RECORD, dir_fd=publisher_fd, follow_symlinks=False)
            if (not _binding_custody(after) or not os.path.samestat(before, after)
                    or after.st_mtime_ns != before.st_mtime_ns or len(data) != before.st_size
                    or len(data) != after.st_size):
                raise ContractError("CONSUMER_APPLY_BINDING_UNSAFE", "Onboarding binding changed during read")
    except OSError:
        raise ContractError("CONSUMER_APPLY_BINDING_UNSAFE", "Cannot read the onboarding binding") from None
    try:
        record = json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        raise ContractError("CONSUMER_APPLY_BINDING_SCHEMA", "Onboarding binding is incomplete or invalid") from None
    if _validate_onboarding_binding(record, consumer_fd, publisher_fd) != data:
        raise ContractError("CONSUMER_APPLY_BINDING_SCHEMA", "Onboarding binding is not canonical")
    return record


def _write_onboarding_binding(consumer_fd: int, publisher_fd: int, record: dict) -> None:
    """Persist the immutable binding under the caller's two held root locks."""
    data = _validate_onboarding_binding(record, consumer_fd, publisher_fd)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(ONBOARDING_RECORD, flags, 0o600, dir_fd=publisher_fd)
    except FileExistsError:
        raise ContractError("CONSUMER_APPLY_BINDING_EXISTS", "Existing onboarding binding requires explicit recovery") from None
    except OSError:
        raise ContractError("CONSUMER_APPLY_BINDING_IO", "Cannot reserve the onboarding binding") from None
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(publisher_fd)
    except OSError:
        # An incomplete binding remains a refusal until explicitly reconciled.
        raise ContractError("CONSUMER_APPLY_BINDING_IO", "Onboarding binding write did not complete") from None
    if _read_onboarding_binding(consumer_fd, publisher_fd) != record:
        raise ContractError("CONSUMER_APPLY_BINDING_UNSAFE", "Onboarding binding readback disagrees")


def _bounded_documents(metadata):
    documents = _documents(**metadata)
    if any(len(data) > MAX_FILE_BYTES for data in documents.values()):
        raise ContractError("CONSUMER_INIT_SIZE", "A generated consumer contract file exceeds the input limit")
    return documents


def init_homebrew_consumer(project, destinations, version, *, dry_run=False, resume=False, **metadata):
    """Validate a new contract with the existing engine before writing it."""
    project_root = _project_root(project)
    destinations_path = _validate_input_file(destinations)
    documents = _bounded_documents(metadata)
    with TemporaryDirectory(prefix="rs9-consumer-init-") as staging:
        for filename, data in documents.items():
            _write_stage_file(Path(staging), f".rs9/{filename}", data)
        intent = json.loads(normalize(staging, destinations_path, version))

    try:
        root_fd = _open_root(project_root)
    except ContractError as error:
        raise ContractError(error.code, "Cannot open the consumer project directory") from None
    try:
        outcome = _initialize_directory(root_fd, documents, dry_run=dry_run, resume=resume)
    except OSError:
        raise ContractError("CONSUMER_INIT_CONFINEMENT", "Consumer contract operation could not complete") from None
    except ContractError as error:
        if error.code in {"INSTANCE_BUSY", "OUTPUT_CONFINEMENT"}:
            raise ContractError(error.code, "The consumer contract write could not complete") from None
        raise
    finally:
        os.close(root_fd)
    return {
        "schema": "rs9.consumer-init.v1alpha1",
        "outcome": outcome,
        "dryRun": dry_run,
        "consumerId": intent["project"]["id"],
        "version": version,
        "destination": intent["targets"][0]["destination"],
        "files": {f".rs9/{name}": sha256(data).hexdigest() for name, data in documents.items()},
        "remoteStatus": "unknown",
        "qualified": False,
        "publicationAuthority": False,
        "publicationEnabled": False,
    }


def _observe_consumer_at(root_fd, documents):
    contract_fd = _open_contract(root_fd)
    if contract_fd is None:
        return "would-create", list(documents)
    try:
        missing = _missing_documents(contract_fd, documents)
        return ("would-resume" if missing else "unchanged"), list(missing)
    finally:
        os.close(contract_fd)


@contextmanager
def _stage_onboarding_input(destinations, documents):
    destination_path = _validate_input_file(destinations)
    with _open_onboarding_root(destination_path.parent) as (destination_fd, _):
        destination_bytes = _read_file(destination_fd, destination_path.name)
    with TemporaryDirectory(prefix="rs9-consumer-plan-") as scratch:
        stage = Path(scratch).resolve(strict=True)
        for name, data in documents.items():
            _write_stage_file(stage, f".rs9/{name}", data)
        yield stage, _write_stage_file(stage, "destinations.toml", destination_bytes)


def _plan_consumer_at(consumer_fd, publisher_root, publisher_fd, documents, stage, snapshot,
                      version, consumer_id, version_provider, *, writer_locked, onboarding_operation_id=None):
    manifest, manifest_bytes = _load_manifest(publisher_root, publisher_fd)
    manifest_sha = sha256(manifest_bytes).hexdigest()
    before = _observe_consumer_at(consumer_fd, documents)
    consumer = _load_consumer(stage, snapshot, version=version)
    target = consumer["target"]
    registration = dict(_register_consumer_at(
        publisher_root, publisher_fd, writer_locked=writer_locked, consumer_id=consumer_id,
        project=stage, destinations=snapshot, destination_id=target["destination"],
        package_id=target["package"], version_provider=version_provider, dry_run=True,
        onboarding_operation_id=onboarding_operation_id,
    ))
    if registration["outcome"] not in {"ready", "resume", "noop"}:
        raise ContractError("CONSUMER_PLAN_PUBLISHER", "The local publisher cannot accept this registration plan")
    if not any(row["path"] == INSTANCE_FILE and row["state"] == "exact"
               and row["desired_sha256"] == manifest_sha for row in registration["files"]):
        raise ContractError("CONSUMER_PLAN_CHANGED", "The publisher manifest changed during planning")
    if _observe_consumer_at(consumer_fd, documents) != before:
        raise ContractError("CONSUMER_PLAN_CHANGED", "The consumer contract changed during planning")

    outcome, missing = before
    plan = {
        "schema": "rs9.consumer-plan.v1alpha1",
        "consumer": {
            "outcome": outcome,
            "missingFiles": [f".rs9/{name}" for name in sorted(missing)],
            "files": {f".rs9/{name}": sha256(data).hexdigest() for name, data in documents.items()},
            "intent": consumer["normalized"],
        },
        "publisher": {
            "id": registration["instance_id"],
            "repository": manifest["hosting"]["publisher_repository"],
            "branch": manifest["hosting"]["publisher_branch"],
            "manifestSha256": manifest_sha,
            "engine": registration["engine"],
            "template": registration["template"],
            "outcome": registration["outcome"],
            "reviewSha256": registration["planSha256"],
            "desiredStateSha256": registration["desiredStateSha256"],
            "observedStateSha256": registration["observedStateSha256"],
        },
        "destinationsSha256": consumer["destinations_sha256"],
        "remoteState": "unknown",
        "qualified": False,
        "publicationAuthority": False,
        "publicationEnabled": False,
    }
    return {**plan, "planSha256": record_sha256(plan)}, registration



def plan_homebrew_consumer(project, publisher, destinations, version, *, version_provider, **metadata):
    """Preview creation and publisher registration using a single staged contract."""
    project_root = _project_root(project)
    _reject_parent_components(publisher)
    publisher_root = _validate_root(publisher)
    documents = _bounded_documents(metadata)
    with _open_onboarding_root(project_root) as (consumer_fd, _), \
         _open_onboarding_root(publisher_root) as (publisher_fd, _), \
         _stage_onboarding_input(destinations, documents) as (stage, snapshot):
        plan, _ = _plan_consumer_at(
            consumer_fd, publisher_root, publisher_fd, documents, stage, snapshot,
            version, metadata["consumer_id"], version_provider, writer_locked=False,
        )
        return plan


def _onboarding_binding(plan, registration, consumer_fd, publisher_fd, consumer_id, operation_id, staging=None):
    consumer = plan["consumer"]
    publisher = plan["publisher"]
    target_path = _registration_path(consumer_id)
    rows = registration["files"]
    target = next((row for row in rows if row["path"] == target_path), None)
    if target is None or any(row["state"] != "exact" and row["path"] != target_path for row in rows):
        raise ContractError("CONSUMER_APPLY_PUBLISHER_BASE", "Publisher requires separate managed-file reconciliation")
    record = {
        "schema": _ONBOARDING_SCHEMA,
        "operationId": operation_id,
        "planSha256": plan["planSha256"],
        "destinationsSha256": plan["destinationsSha256"],
        "consumerRoot": _onboarding_root_identity(consumer_fd),
        "publisherRoot": _onboarding_root_identity(publisher_fd),
        "consumerOutcome": consumer["outcome"],
        "consumerFiles": {name.removeprefix(".rs9/"): {
            "before": None if name in consumer["missingFiles"] else digest, "after": digest,
        } for name, digest in consumer["files"].items()},
        "publisher": {
            "manifestSha256": publisher["manifestSha256"],
            "beforeStateSha256": publisher["observedStateSha256"],
            "desiredStateSha256": publisher["desiredStateSha256"],
            "reviewSha256": publisher["reviewSha256"],
            "registrationSha256": target["desired_sha256"],
            "managedPreimagesSha256": record_sha256(rows),
        },
    }
    if staging is not None:
        record.update(schema=_ONBOARDING_STAGED_SCHEMA, staging=staging)
    return record


def _resume_before_registration(record, plan, registration, consumer_fd, publisher_fd, consumer_id, documents):
    """Confirm only a known consumer prefix with the exact original publisher observation."""
    consumer = plan["consumer"]
    now_missing = set(consumer["missingFiles"])
    initial_missing = [f".rs9/{name}" for name in documents if record["consumerFiles"][name]["before"] is None]
    progressed = len(initial_missing) - len(now_missing)
    if (progressed < 0 or now_missing != set(initial_missing[progressed:])
            or (record["consumerOutcome"] != "would-create" and consumer["outcome"] == "would-create")):
        raise ContractError("CONSUMER_APPLY_BINDING_CHANGED", "Consumer progress does not match the reviewed install")
    original = {key: value for key, value in plan.items() if key != "planSha256"}
    original["consumer"] = {**consumer, "outcome": record["consumerOutcome"], "missingFiles": sorted(initial_missing)}
    original["planSha256"] = record_sha256(original)
    expected = _onboarding_binding(original, registration, consumer_fd, publisher_fd, consumer_id,
                                   record["operationId"], record.get("staging"))
    if expected != record:
        raise ContractError("CONSUMER_APPLY_BINDING_CHANGED", "Onboarding state differs from the original binding")


def _reconcile_publisher_onboarding(record, plan, registration, consumer_fd, publisher_fd, consumer_id):
    """Prove publisher progress by reconstructing the bound original review."""
    publisher = plan["publisher"]
    original_publisher = record["publisher"]
    if plan["consumer"]["outcome"] != "unchanged" or publisher["outcome"] not in {"resume", "noop"}:
        return False
    observed_state = publisher["observedStateSha256"]
    desired_state = original_publisher["desiredStateSha256"]
    predecessor = original_publisher["beforeStateSha256"]
    if observed_state not in (desired_state, predecessor) or (
        publisher["outcome"] == "noop" and observed_state != desired_state
    ):
        return False

    target = _registration_path(consumer_id)
    rows = registration["files"]
    registered = next((row for row in rows if row["path"] == target), None)
    if (registered is None or registered["desired_sha256"] != original_publisher["registrationSha256"]
            or (observed_state == desired_state and registered["state"] != "exact")):
        return False
    state_bytes = _render_state(
        _read_file(publisher_fd, INSTANCE_FILE), publisher["template"]["sha256"],
        [{"path": row["path"], "role": row["role"], "sha256": row["desired_sha256"], "mode": 0o644}
         for row in rows],
    )
    if sha256(state_bytes).hexdigest() != desired_state:
        return False
    # The entered operation could only add its own registration. Every other
    # managed row must match the original observation exactly.
    missing_target = {**registered, "state": "missing", "observed_sha256": None, "observed_mode": None}
    original_rows = [row if row["path"] != target else missing_target for row in rows]
    if record_sha256(rows) == original_publisher["managedPreimagesSha256"]:
        original_rows = rows
    elif record_sha256(original_rows) != original_publisher["managedPreimagesSha256"]:
        return False

    state_info = {"state": "missing" if predecessor is None else "present",
                  "mode": None if predecessor is None else 0o644, "sha256": predecessor}
    review_digest = _registration_review_digest(original_rows, state_info, state_bytes, None, consumer_id)
    if review_digest != original_publisher["reviewSha256"]:
        return False
    original = {key: value for key, value in plan.items() if key != "planSha256"}
    original["consumer"] = {
        **plan["consumer"],
        "outcome": record["consumerOutcome"],
        "missingFiles": sorted(f".rs9/{name}" for name, row in record["consumerFiles"].items() if row["before"] is None),
    }
    original["publisher"] = {
        **publisher, "outcome": "ready", "reviewSha256": review_digest, "observedStateSha256": predecessor,
    }
    original["planSha256"] = record_sha256(original)
    if original["planSha256"] != record["planSha256"]:
        return False
    return _onboarding_binding(
        original, {"files": original_rows}, consumer_fd, publisher_fd, consumer_id, record["operationId"],
        record.get("staging"),
    ) == record


def _staging_cleanup_pending(stages, roots):
    """Read residual staging without changing the cause of an apply failure."""
    try:
        for fd in stages:
            if fd is not None:
                with os.scandir(fd) as entries:
                    if next(entries, None) is not None:
                        return True
        for fd in roots:
            with os.scandir(fd) as entries:
                if any(entry.name.startswith((".rs9-instance-upgrade-", ".rs9-instance-stage-"))
                       for entry in entries):
                    return True
    except OSError:
        # An unreadable staging location cannot prove cleanup completed.
        return True
    return False


def _onboarding_apply_result(plan_sha, outcome, consumer_effect, publisher_effect, *, journal_retained,
                             error=None, cleanup_pending=False):
    result = {
        "schema": "rs9.consumer-apply.v1alpha1",
        "planSha256": plan_sha,
        "outcome": outcome,
        "consumerEffect": consumer_effect,
        "publisherEffect": publisher_effect,
        "journalRetained": journal_retained,
        "remoteState": "unknown",
        "qualified": False,
        "publicationAuthority": False,
        "publicationEnabled": False,
    }
    if error is not None:
        result["error"] = error
    if cleanup_pending:
        result["cleanupPending"] = True
    return result


def apply_homebrew_consumer(project, publisher, destinations, version, *, version_provider,
                            expected_plan_sha256, resume=False, **metadata):
    """Apply an exact reviewed local plan, retaining the binding on interruption."""
    _validate_sha(expected_plan_sha256, "consumer onboarding plan")
    consumer_id = metadata["consumer_id"]
    documents = _bounded_documents(metadata)
    publisher_root = Path(os.path.abspath(publisher))
    with _lock_onboarding_roots(project, publisher) as (consumer_fd, publisher_fd), \
         _stage_onboarding_input(destinations, documents) as (stage, snapshot), ExitStack() as staging_stack:
        record = _read_onboarding_binding(consumer_fd, publisher_fd)
        if record is not None and not resume:
            raise ContractError("CONSUMER_APPLY_BINDING_EXISTS", "Existing onboarding binding requires explicit recovery")
        if resume and record is None:
            raise ContractError("CONSUMER_APPLY_NO_BINDING", "No onboarding binding is available to resume")
        if record is not None and record["planSha256"] != expected_plan_sha256:
            raise ContractError("CONSUMER_APPLY_BINDING_CHANGED", "Recovery requires the original reviewed plan digest")
        plan, registration = _plan_consumer_at(
            consumer_fd, publisher_root, publisher_fd, documents, stage, snapshot,
            version, consumer_id, version_provider, writer_locked=True,
            onboarding_operation_id=record["operationId"] if record is not None else None,
        )
        publisher_plan = plan["publisher"]
        if publisher_plan["outcome"] == "resume" and record is None:
            raise ContractError("CONSUMER_APPLY_PENDING_PUBLISHER", "Publisher transaction requires ownership reconciliation")
        if any(name.startswith((".rs9-instance-upgrade-", ".rs9-instance-stage-"))
               for fd in (consumer_fd, publisher_fd) for name in os.listdir(fd)):
            raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "A prior staging effect requires ownership reconciliation")
        reconciled = False
        operation_id = uuid4().hex if record is None else record["operationId"]
        stage_name = f"{_ONBOARDING_STAGE_PREFIX}{operation_id}"
        bound_stage = record is None or "staging" in record
        consumer_stage = publisher_stage = None
        for fd in (consumer_fd, publisher_fd):
            unexpected = {name for name in os.listdir(fd) if name.startswith(_ONBOARDING_STAGE_PREFIX)}
            allowed = {stage_name} if record is not None and bound_stage else set()
            if unexpected - allowed:
                raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "An unbound staging directory requires reconciliation")
        if record is None:
            if plan["planSha256"] != expected_plan_sha256:
                raise ContractError("CONSUMER_APPLY_PLAN_CHANGED", "The reviewed onboarding plan no longer matches")
            if plan["consumer"]["outcome"] == "unchanged" and publisher_plan["outcome"] == "noop":
                return _onboarding_apply_result(expected_plan_sha256, "noop", "completed", "completed",
                                                journal_retained=False)
            consumer_stage = staging_stack.enter_context(_hold_stage_directory(consumer_fd, stage_name, create=True))
            publisher_stage = staging_stack.enter_context(_hold_stage_directory(publisher_fd, stage_name, create=True))
            stage_identities = {"consumer": _onboarding_root_identity(consumer_stage),
                                "publisher": _onboarding_root_identity(publisher_stage)}
            record = _onboarding_binding(plan, registration, consumer_fd, publisher_fd, consumer_id,
                                         operation_id, stage_identities)
            _write_onboarding_binding(consumer_fd, publisher_fd, record)
        else:
            matches_progress = _reconcile_publisher_onboarding(record, plan, registration, consumer_fd, publisher_fd, consumer_id)
            if publisher_plan["outcome"] == "resume" and not matches_progress:
                raise ContractError("CONSUMER_APPLY_BINDING_CHANGED", "Publisher progress does not match the original binding")
            reconciled = matches_progress and publisher_plan["outcome"] == "noop"
            if not matches_progress:
                _resume_before_registration(record, plan, registration, consumer_fd, publisher_fd, consumer_id, documents)
            if bound_stage:
                consumer_stage = staging_stack.enter_context(_hold_stage_directory(
                    consumer_fd, stage_name, expected=record["staging"]["consumer"], allow_missing=reconciled))
                publisher_stage = staging_stack.enter_context(_hold_stage_directory(
                    publisher_fd, stage_name, expected=record["staging"]["publisher"], allow_missing=reconciled))

        effects = ["completed", "completed"] if reconciled else ["uncertain", "pending"]
        journal_retained = True
        cleanup_pending = False

        def mark_cleanup_pending():
            nonlocal cleanup_pending
            cleanup_pending = True

        try:
            if bound_stage:
                if (publisher_stage is not None and plan["consumer"]["outcome"] != "unchanged"
                        and os.listdir(publisher_stage)):
                    raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "Publisher staging predates consumer completion")
                if consumer_stage is not None:
                    _stage_directory_custody(consumer_fd, stage_name, consumer_stage)
                    _clear_bound_stage(consumer_stage, consumer_fd, {
                        f".rs9/{name}": (data, 0o644) for name, data in documents.items()
                        if record["consumerFiles"][name]["before"] is None
                    })
            if not reconciled:
                _initialize_directory(consumer_fd, documents, dry_run=False, resume=True,
                                      staging_fd=consumer_stage if bound_stage else consumer_fd,
                                      bound_stage=bound_stage,
                                      cleanup_pending=mark_cleanup_pending)
                if _observe_consumer_at(consumer_fd, documents) != ("unchanged", []):
                    raise ContractError("CONSUMER_APPLY_VERIFY", "The complete consumer contract could not be verified")
                effects = ["completed", "uncertain"]
            if not reconciled or publisher_stage is not None:
                if publisher_stage is not None:
                    _stage_directory_custody(publisher_fd, stage_name, publisher_stage)
                target = plan["consumer"]["intent"]["targets"][0]
                registered = _register_consumer_at(
                    publisher_root, publisher_fd, writer_locked=True, consumer_id=consumer_id,
                    project=stage, destinations=snapshot, destination_id=target["destination"],
                    package_id=target["package"], version_provider=version_provider,
                    expected_plan_sha256=publisher_plan["reviewSha256"],
                    onboarding_operation_id=record["operationId"], staging_fd=publisher_stage,
                )
                if registered.get("cleanupPending"):
                    mark_cleanup_pending()
                if registered["outcome"] not in {"created", "noop"}:
                    raise ContractError("CONSUMER_APPLY_VERIFY", "Publisher registration requires reconciliation")
                verified, _ = _plan_consumer_at(
                    consumer_fd, publisher_root, publisher_fd, documents, stage, snapshot,
                    version, consumer_id, version_provider, writer_locked=True,
                )
                if (verified["consumer"]["outcome"] != "unchanged" or verified["publisher"]["outcome"] != "noop"
                        or verified["publisher"]["observedStateSha256"] != record["publisher"]["desiredStateSha256"]):
                    raise ContractError("CONSUMER_APPLY_VERIFY", "The final onboarding state could not be verified")
                effects[1] = "completed"
            if cleanup_pending:
                raise ContractError("CONSUMER_APPLY_STAGE_PENDING", "Staging cleanup requires reconciliation")
            if _read_onboarding_binding(consumer_fd, publisher_fd) != record:
                raise ContractError("CONSUMER_APPLY_BINDING_CHANGED", "The binding changed before closeout")
            if bound_stage:
                cleanup_pending = True
                _remove_stage_directory(consumer_fd, stage_name, consumer_stage)
                _remove_stage_directory(publisher_fd, stage_name, publisher_stage)
                cleanup_pending = False
            os.unlink(ONBOARDING_RECORD, dir_fd=publisher_fd)
            journal_retained = False
            os.fsync(publisher_fd)
        except (ContractError, OSError) as error:
            code = error.code if isinstance(error, ContractError) else "CONSUMER_APPLY_IO"
            pending = cleanup_pending or _staging_cleanup_pending(
                (consumer_stage, publisher_stage), () if bound_stage else (consumer_fd, publisher_fd),
            )
            return _onboarding_apply_result(expected_plan_sha256, "held", *effects,
                                            journal_retained=journal_retained, error=code, cleanup_pending=pending)
        outcome = "reconciled" if reconciled else "resumed" if resume else "applied"
        return _onboarding_apply_result(expected_plan_sha256, outcome, *effects, journal_retained=False)
