"""Synthetic tagged releases served by an in-memory client; never live evidence."""
import hashlib
import json
import tarfile

from rs9.errors import ContractError
from rs9.release_core import digest
from rs9.scratch import canonical
from tests.shadow_fixtures import tar_bytes

COMMIT, TREE, TAG_OBJECT = "a" * 40, "b" * 40, "c" * 40
LEGAL = {"LICENSE": b"Synthetic license\n", "NOTICE": b"Synthetic notice\n",
         "COMMERCIAL-LICENSE.md": b"Synthetic commercial terms\n"}


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def configuration(project, *, commands=None, platforms=("any",)):
    """Return ``.rs9`` bytes with the shape that the Theme Forge npm tenants tag."""
    commands = commands or {}
    package = "@knowledge-forge-ai/" + project
    project_toml = f'''schema = "rs9.project.v1alpha1"
[project]
id = "{project}"
name = "Synthetic"
repository = "Knowledge-Forge-AI/{project}"
[license]
expression = "AGPL-3.0-or-later"
source = "tagged-repository"
files = ["LICENSE", "NOTICE", "COMMERCIAL-LICENSE.md"]
[runtime]
kind = "node"
''' + "".join(f'[[commands]]\nname = "{name}"\ninterface = "cli"\n' for name in commands)
    mapping = ", ".join(f'{name} = "package/{path}"' for name, path in commands.items())
    releases_toml = f'''schema = "rs9.releases.v1alpha1"
[release]
tag = "v{{version}}"
prerelease = "reject"
[evidence]
profile = "npm-package-archive.v1alpha1"
checksums = "SHA256SUMS"
assets = [{{ role = "provenance", name = "PROVENANCE.json" }}, {{ role = "notice", name = "NOTICE" }}]
[[assets]]
id = "package"
name = "{project}-{{version}}.tgz"
format = "npm-tarball"
platforms = {json.dumps(list(platforms))}
commands = {{ {mapping} }}
'''
    npm_toml = f'''schema = "rs9.npm.v1alpha1"
[[packages]]
id = "main"
name = "{package}"
assets = ["package"]
[[publish]]
package = "main"
destination = "npm"
'''
    return {"project.toml": project_toml.encode(), "releases.toml": releases_toml.encode(), "npm.toml": npm_toml.encode()}


class FakeClient:
    """Serve exact public URLs. An unknown URL fails like a missing resource."""
    def __init__(self, routes):
        self.routes, self.receipts = routes, []

    def get(self, url, *, request_class, limit=16 * 1024 ** 2, expected_size=None, no_redirect=False):
        if url not in self.routes:
            raise ContractError("FETCH_FAILED", "Synthetic resource is missing", details={"http_status": 404})
        return self.routes[url]

    def json(self, url, **kwargs):
        return json.loads(self.get(url, **kwargs))


class TaggedRelease:
    """One synthetic release. Change ``files`` or ``package`` before ``build``."""
    def __init__(self, project, product_class, *, version="1.2.3", commands=None, platforms=("any",)):
        self.project, self.product_class, self.version = project, product_class, version
        self.repository, self.tag = "Knowledge-Forge-AI/" + project, "v" + version
        self.files = configuration(project, commands=commands, platforms=platforms)
        self.package = {"name": "@knowledge-forge-ai/" + project, "version": version, "license": "AGPL-3.0-or-later"}
        if commands:
            self.package["bin"] = {name: "./" + path for name, path in commands.items()}
        self.commands = commands or {}
        self.source = {**LEGAL, "package-lock.json": b"{}\n"}
        self.config_mode = "100644"

    def build(self):
        packaged = canonical(self.package)
        members = [("package/package.json", packaged), ("package/NOTICE", LEGAL["NOTICE"])]
        members += [("package/" + path, b"#!/usr/bin/env node\n") for path in self.commands.values()]
        payload = tar_bytes([(name, data, 0o644, tarfile.REGTYPE, "") for name, data in members])
        assets = {self.project + "-" + self.version + ".tgz": payload, "NOTICE": LEGAL["NOTICE"],
                  "PROVENANCE.json": canonical({"release": {"repository": self.repository, "tag": self.tag}})}
        assets["SHA256SUMS"] = "".join(digest(data) + "  " + name + "\n" for name, data in sorted(assets.items())).encode()
        source = {**self.source, "package.json": packaged, **{".rs9/" + name: data for name, data in self.files.items()}}
        base = "https://api.github.com/repos/" + self.repository
        download = "https://github.com/" + self.repository + "/releases/download/" + self.tag + "/"
        rows = [{"id": index + 1, "name": name, "size": len(data), "digest": "sha256:" + digest(data),
                 "state": "uploaded", "browser_download_url": download + name}
                for index, (name, data) in enumerate(sorted(assets.items()))]
        api = {base: {"id": 12, "full_name": self.repository},
               base + "/git/ref/tags/" + self.tag: {"ref": "refs/tags/" + self.tag, "object": {"type": "tag", "sha": TAG_OBJECT}},
               base + "/git/tags/" + TAG_OBJECT: {"sha": TAG_OBJECT, "object": {"type": "commit", "sha": COMMIT}},
               base + "/git/commits/" + COMMIT: {"sha": COMMIT, "tree": {"sha": TREE}},
               base + "/git/trees/" + TREE + "?recursive=1": {"sha": TREE, "truncated": False, "tree": [
                   {"path": path, "type": "blob", "mode": self.config_mode if path.startswith(".rs9/") else "100644", "sha": blob(data)}
                   for path, data in sorted(source.items())]},
               base + "/releases/tags/" + self.tag: {"id": 34, "tag_name": self.tag, "target_commitish": "main", "draft": False,
                   "prerelease": False, "immutable": False, "published_at": "2026-12-20T00:00:00Z", "assets": rows}}
        routes = {url: canonical(value) for url, value in api.items()}
        routes.update({download + name: data for name, data in assets.items()})
        raw = "https://raw.githubusercontent.com/" + self.repository + "/" + COMMIT + "/"
        routes.update({raw + path: data for path, data in source.items()})
        expected = {"project": self.project, "product_class": self.product_class,
                    "evidence_profile": "npm-package-archive.v1alpha1", "version": self.version,
                    "repository": self.repository, "repository_id": 12, "tag": self.tag, "tag_object": TAG_OBJECT,
                    "release_id": 34, "commit": COMMIT, "tree": TREE, "immutable": False,
                    "published_at": "2026-12-20T00:00:00Z", "contains_rs9": True, "truncated": False,
                    "assets": [{"id": row["id"], "name": row["name"], "size": row["size"], "sha256": row["digest"][7:]} for row in rows]}
        return expected, FakeClient(routes)


def library():
    return TaggedRelease("theme-forge-odysseus", "js-library")


def command_line():
    return TaggedRelease("theme-forge-stellar-loom", "pure-js-cli", commands={"tfsl": "bin/tfsl.js"})
