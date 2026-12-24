# RS9 tagged intake v1alpha1

Status: implemented for intake only (`rs9.tagged_intake`,
`rs9.tagged_configuration`). No publication capability. Decision:
[ADR 0023](../adr/0023-tagged-configuration-ingestion-for-theme-forge.md).

## Usage

```sh
PYTHONPATH=src python3 -m rs9.tagged_intake \
  --destinations DESTINATIONS.toml --scratch EMPTY_DIRECTORY [--project ID]
```

Run it from the repository root, or name the root with `--repository`.
`--project` is repeatable; the default is every admitted project. The command
makes unauthenticated reads of GitHub and npm, and writes only below the scratch
directory, in one new directory per project.

| Exit status | Meaning |
|---|---|
| 0 | Every selected release is `authenticated`. |
| 1 | None was refused; at least one is `pending`. |
| 2 | At least one was refused, or an input was invalid. |

## Admission pins

`operators/theme-forge-tagged-202612/expectations.json` has schema
`rs9.tagged-release-expectations.v1alpha1` and a list of `projects`. Every key is
required and unknown keys are refused:

- `project`, `product_class`, `evidence_profile`, `version`;
- `repository`, `repository_id`, `release_id`, `published_at`, `immutable`;
- `tag`, `tag_object`, `commit`, `tree`, `contains_rs9` (always true),
  `truncated` (always false);
- `assets`: `id`, `name`, `size` and `sha256` for every selected asset.

`product_class` must equal the reviewed mapping in `rs9.product_classes`. The tag
must be one annotated tag object. A selected asset without a pin is refused.
`immutable` records what GitHub reported; false does not block admission.

## Sequence

1. Read the pinned tree and its `.rs9/` blobs. Only known configuration files
   with mode `100644` are allowed, and each must match its tree digest.
2. Take the version from the tag, using the tagged tag template.
3. Normalize the files with the operator's destinations file, and check the
   product class contract.
4. Capture the release and authenticate it.
5. Re-derive the intent from the authenticated bytes (below).
6. Compare the capture with the pins.
7. For Nebular, capture the npm wrapper.
8. Evaluate the evidence profile. For an npm profile, every tagged npm target must
   name the package in the tarball (`PACKAGE_IDENTITY`).
9. Write `summary/tagged-intake.json`.

Bytes read in step 1 are provisional. Nothing relies on them until step 5.
Fetched data that lacks an expected field refuses that release (`INVALID_EVIDENCE`);
the remaining projects still run.

## Re-derivation

`rs9.bootstrap.require_configuration_authority` applies this to every
non-bootstrap release. The refusal code is `RELEASE_CONFIG_DERIVATION`, with one
of these rules:

| Rule | Refused when |
|---|---|
| `tag-template` | The release tag does not fit the tagged template. |
| `inputs` | The intent has no valid input list, or names two destinations files. |
| `intent` | Any field other than targets differs from the tagged configuration. |
| `targets` | The targets are not exactly the tagged publications. |
| `target-assets` | A target names an asset outside its tagged package. |
| `selection` | The authenticated selection differs from the derived one. |

Comparison uses canonical JSON, so `true` does not equal `1`. An invalid tagged
file keeps its own configuration error code. A digest mismatch is still reported
first, as `RELEASE_CONFIG_BINDING`. An intent that records no destinations file
must have no targets.

## Library product class

`js-library` requires the Node runtime, `npm-package-archive.v1alpha1`, and npm as
the only adapter. Commands, checks, launchers and a desktop entry are refused, and
so is a `bin` or `directories.bin` entry in the authenticated package, because npm
installs commands from both (`PRODUCT_CLASS`). It has no distribution architectures
(`UNSUPPORTED_PLATFORM`).

## Result

The `rs9.tagged-intake.v1alpha1` result has `status` `authenticated` or `pending`,
the authenticated release record, the profile result and the targets. It always has
these `non_claims`, all false: `publication_authorized`, `native_qualified`,
`npm_publication_observed` and `legal_resolution`. The file is an audit record and
cannot authorize later work.

`pending` has one possible reason, `npm-wrapper-unpublished`: npm has a record of
the wrapper package, and that record lacks the exact version. The profile is then
not evaluated and `profile_result` is null. Run intake again, in new scratch, after
the wrapper is on npm. If npm has no record of the package at all, intake refuses.

## What would make this wrong

1. An intent with an edited command, license, asset, tag or publication, and
   correct input digests, is accepted.
2. A release whose tag object, commit, tree or asset differs from its pin is
   reported as `authenticated` or `pending`.
3. `pending` hides a digest, identity or transport failure.
4. An operator routing fact is reported as confirmed by the tagged files.
5. The result file is accepted anywhere as proof of publication or qualification.

## Local links

- [Configuration v1alpha1](rs9-config-v1alpha1.md)
- [Release record v1alpha1](rs9-release-record-v1alpha1.md)
- [Bootstrap tenant v1alpha1](rs9-bootstrap-tenant-v1alpha1.md)
