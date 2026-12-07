# Archive Path Audit

Inspect a ZIP archive before handing it to an extractor. This dependency-free Python CLI reads central-directory metadata and reports path hazards, extraction target collisions, special entries, encryption flags, and declared resource-budget violations. It never extracts files, opens member payloads, modifies the archive, or contacts a network service.

Requires Python 3.11 or later.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/archive-path-audit downloads.zip
.venv/bin/archive-path-audit downloads.zip --format json --max-total-bytes 52428800
```

On Windows, use `.venv\Scripts\python.exe` and `.venv\Scripts\archive-path-audit.exe`. The module entry point is `python -m archive_path_audit`.

## Runnable example

Generate synthetic fixtures without extracting them:

```sh
python3 - <<'PY'
from zipfile import ZipFile
with ZipFile('example.zip', 'w') as archive:
    archive.writestr('docs/readme.txt', 'hello')
    archive.writestr('../escape.txt', 'no extraction occurs')
PY
archive-path-audit example.zip
```

Expected output (exit code **1**):

```text
FINDINGS "example.zip": 2 members, 25 declared bytes, 1 findings
  parent_traversal: member 2 "../escape.txt": Name contains a parent traversal component
```

Exit codes: **0** means no configured metadata findings, **1** means findings, **2** means an unreadable/malformed archive or invalid arguments. In JSON mode, archive errors are emitted as a JSON error object on stdout. Argument/limit errors use argparse's stderr output even with `--format json`.

## Checks

All findings fail the audit; there are no silent allowlists or automatic repairs.

| Finding | Examples |
| --- | --- |
| Parent traversal | `../file`, `a/../file`, `..\file` |
| Absolute/rooted/drive-relative path | `/file`, `C:\file`, `C:file`, UNC/device prefixes |
| Nonportable or ambiguous path | Backslashes, repeated separators, dot components, empty target |
| Windows name hazards | Device names, reserved characters (including colon/alternate stream syntax), trailing dots/spaces |
| Nonprinting characters | NUL, newlines, terminal controls, Unicode format characters |
| Alternate path metadata | Info-ZIP Unicode Path extra field (`0x7075`) |
| Target collisions | Exact/lexical duplicates, casefold, NFC Unicode and trailing-dot/space aliases; implicit parent directories included |
| File/directory conflicts | File `a` alongside `a/b` or directory `a/`, in either archive order |
| Special entries | Unix symlinks, devices, sockets, FIFOs; inconsistent directory flags or nonempty directories |
| Encryption | Traditional or strong encryption flags |
| Declared budgets | Member count, member bytes, total expanded bytes, expansion ratio |
| Path budgets | UTF-8 full-name bytes, component bytes, nesting depth |

ZIP member names and archive paths are JSON-escaped in text output. JSON uses schema version `1`, 1-based central-directory member indices, stable finding codes, related-member indices for collisions, declared totals and active limits. Findings are ordered by member index (archive findings first), code and related member. Repeating an audit of the same archive with the same path and limits gives the same output.

The `unicode_path_extra` finding rejects any central-directory Info-ZIP Unicode
Path extra field. That field can supply a filename different from the original
central-directory name checked by this audit; see [ZIP specification section 4.6.9](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT).
This conservative policy also rejects legitimate fields whose alternate name
matches the ordinary name, as well as unsupported versions or invalid field
bodies. The audit does not use the alternate name or its CRC to decide whether
to accept a field; it reports the original name and one finding per member.
Python's ZIP parser may decode and validate these fields before the audit runs;
malformed fields can instead produce an archive error (exit 2), depending on the
Python version. Ordinary UTF-8 filenames without this field remain supported.
Local-header-only fields and other alternate-name extensions are outside this
check.

The Python API is `from archive_path_audit import audit, Limits`; `audit(path, Limits(...))` returns the same report dictionary and raises IO/ZIP errors to the caller.

## Budgets

| Option | Default |
| --- | ---: |
| `--max-members` | 10,000 (including directory entries) |
| `--max-member-bytes` | 104,857,600 |
| `--max-total-bytes` | 1,073,741,824 |
| `--max-ratio` | 1,000 |
| `--max-path-bytes` | 4,096 |
| `--max-component-bytes` | 255 |
| `--max-depth` | 128 |

Limits are inclusive and nonnegative. Zero is an actual limit, not a disable switch. The ratio compares declared expanded bytes with declared compressed bytes per entry; an empty member has ratio zero and a nonempty member with zero compressed bytes always fails. Sizes include duplicate entries and directory payload declarations. Set larger finite limits explicitly for archives that intentionally exceed the defaults.

Path limits use the decoded central-directory name encoded as UTF-8, regardless
of its original ZIP encoding. `--max-path-bytes` counts the entire original name,
including separators and a directory's trailing slash. `--max-component-bytes`
checks every component, including parent directories; both slash styles separate
components. `--max-depth` counts every nonempty component before resolving dot or
parent components, so `a/./b` has depth 3 and `a/b/` has depth 2. Limits are
configurable policy thresholds, not guarantees about any destination filesystem.

For example, enforce short names and shallow directory trees before a deployment:

```sh
archive-path-audit release.zip --max-path-bytes 240 --max-component-bytes 100 --max-depth 8
```

JSON uses the codes `path_size_limit`, `component_size_limit` and
`path_depth_limit`, at most once each per member. Entries exceeding the depth
limit are rejected and omitted from collision comparisons, which use prefix
indexes whose cost grows with depth. Other path, type and byte-budget checks
still run on those entries. Raising the depth limit also raises this indexing
cost.

## Limits of this preflight

A clean report is a metadata-policy result, not a guarantee of safe extraction. Central-directory declarations can lie. This tool does **not** verify CRCs, payload validity, actual expanded sizes, local-header agreement, member overlap, compression-method support, link targets, nested archives, malware, signatures, destination filesystem state or permissions. Extraction tools may interpret names differently. Casefold/NFC/trailing-character comparison is a conservative portability approximation; it does not model every filesystem, Unicode equivalence or Windows device spelling.

Python's `zipfile` parses the entire central directory before count limits can be checked. This is **not** a memory-bounded hostile-input parser or a decompression-bomb sandbox. Run inspection with suitable process resource limits when metadata itself may be huge. Nothing is extracted or decompressed by this application.

Architecture: `audit.py` reads [`ZipFile.infolist()` metadata](https://docs.python.org/3/library/zipfile.html#zipfile.ZipFile.infolist), checks original names and declared attributes, then indexes lexical/portable paths to find aliases and parent conflicts. `cli.py` handles configuration, escaped reports and exit codes. Runtime dependencies: Python standard library only.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 -m pip install .
python3 -m pip check
```

Tests build real ZIPs, including patched malformed names and metadata, exercise CLI exits, check budget boundaries and verify that no member is opened and the archive remains unchanged. CI installs the package and runs the suite on Python 3.11 and 3.14 on Ubuntu and Windows.

Version 0.2 adds configurable path-size and nesting budgets to ZIP metadata
inspection. Possible later increments: additional archive formats and separately
isolated CRC/payload validation. These are outside the current scope.
