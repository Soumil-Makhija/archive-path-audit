"""Inspect central-directory declarations; never interpret these as trusted facts."""

from dataclasses import asdict, dataclass
from fractions import Fraction
import math
from pathlib import Path
import re
import stat
import struct
import unicodedata
import zipfile


@dataclass(frozen=True)
class Limits:
    max_members: int = 10_000
    max_member_bytes: int = 100 * 1024 * 1024
    max_total_bytes: int = 1024 * 1024 * 1024
    max_ratio: float = 1000.0
    max_path_bytes: int = 4096
    max_component_bytes: int = 255
    max_depth: int = 128

    def __post_init__(self):
        for field in ("max_members", "max_member_bytes", "max_total_bytes",
                      "max_path_bytes", "max_component_bytes", "max_depth"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field} must be a nonnegative integer")
        if (isinstance(self.max_ratio, bool)
                or not isinstance(self.max_ratio, (int, float))
                or not math.isfinite(self.max_ratio) or self.max_ratio < 0):
            raise ValueError("max_ratio must be finite and nonnegative")


_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "123456789¹²³"
}
_INVALID_WINDOWS = set('<>:"|?*')


def _parts(name):
    """Lexical alias key only; the original components are checked separately."""
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        else:
            parts.append(part)
    return tuple(parts)


def _portable(parts):
    return tuple(unicodedata.normalize("NFC", p).casefold().rstrip(" .") for p in parts)


def _has_unicode_path(extra):
    """Walk extra-field records, not arbitrary bytes inside their bodies."""
    offset = 0
    while offset + 4 <= len(extra):
        field_id, size = struct.unpack_from("<HH", extra, offset)
        if field_id == 0x7075:
            return True
        offset += 4 + size
    return False


def audit(path: str | Path, limits: Limits | None = None) -> dict:
    """Return a deterministic, JSON-serializable report or raise a ZIP/IO error.

    Member indices are 1-based central-directory positions, including directories.
    Limits are inclusive: equality passes. All findings produce a failing audit.
    """
    limits = limits or Limits()
    ratio = Fraction(str(limits.max_ratio))
    findings = []
    entries = []

    def add(code, message, entry=None, related=None):
        item = {"code": code, "message": message, "member": None, "name": None}
        if entry is not None:
            item.update(member=entry["index"], name=entry["name"])
        if related is not None:
            item["related_member"] = related["index"]
        findings.append(item)

    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        total = sum(info.file_size for info in infos)
        compressed = sum(info.compress_size for info in infos)
        if len(infos) > limits.max_members:
            add("member_count_limit", f"{len(infos)} members exceeds {limits.max_members}")
        if total > limits.max_total_bytes:
            add("total_size_limit", f"{total} declared bytes exceeds {limits.max_total_bytes}")

        for index, info in enumerate(infos, 1):
            # filename is truncated at NUL by zipfile; orig_filename retains it.
            name = info.orig_filename
            slash = name.replace("\\", "/")
            components = slash.split("/")
            depth = sum(bool(component) for component in components)
            mode = info.external_attr >> 16 if info.create_system == 3 else 0
            kind = stat.S_IFMT(mode)
            directory = slash.endswith("/") or kind == stat.S_IFDIR or bool(info.external_attr & 0x10)
            entry = {"index": index, "name": name, "parts": _parts(name),
                     "directory": directory, "depth": depth}
            entry["portable"] = _portable(entry["parts"])
            entries.append(entry)

            if _has_unicode_path(info.extra):
                add("unicode_path_extra",
                    "Unicode Path extra field can supply an alternate extraction name", entry)
            if not name or not entry["parts"]:
                add("empty_target", "Name resolves to an empty target", entry)
            if any(unicodedata.category(c).startswith("C") for c in name):
                add("control_character", "Name contains a control, format or other nonprinting character", entry)
            if slash.startswith("/") or re.match(r"^[A-Za-z]:", slash):
                add("absolute_path", "Absolute, rooted or drive-relative path", entry)
            if ".." in components:
                add("parent_traversal", "Name contains a parent traversal component", entry)
            if "\\" in name:
                add("backslash_path", "Backslash separator is not portable", entry)
            if any(p in ("", ".") for p in components[:-1]) or components[-1] == ".":
                add("ambiguous_path", "Name contains an empty or dot path component", entry)
            if any(p.endswith((" ", ".")) for p in components if p not in ("", ".", "..")):
                add("trailing_dot_space", "A component ends in a dot or space", entry)
            if any(set(p) & _INVALID_WINDOWS for p in components):
                add("windows_name", "Name contains a Windows-reserved character", entry)
            if any(p.split(".", 1)[0].rstrip(" ").upper() in _RESERVED for p in components):
                add("reserved_name", "Name contains a Windows device name", entry)
            path_bytes = len(name.encode("utf-8"))
            if path_bytes > limits.max_path_bytes:
                add("path_size_limit", f"{path_bytes} UTF-8 path bytes exceeds {limits.max_path_bytes}", entry)
            component_bytes = max((len(p.encode("utf-8")) for p in components), default=0)
            if component_bytes > limits.max_component_bytes:
                add("component_size_limit",
                    f"{component_bytes} UTF-8 bytes in longest component exceeds {limits.max_component_bytes}", entry)
            if depth > limits.max_depth:
                add("path_depth_limit", f"{depth} path components exceeds {limits.max_depth}", entry)
            if kind == stat.S_IFLNK:
                add("symlink", "Unix symlink entry; target is not read", entry)
            elif kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                add("special_entry", "Unix entry is not a regular file or directory", entry)
            if (kind == stat.S_IFREG and directory) or (directory and not slash.endswith("/")):
                add("entry_type_mismatch", "Directory flags and path suffix disagree", entry)
            if directory and info.file_size:
                add("directory_payload", "Directory entry declares nonempty contents", entry)
            if info.flag_bits & (1 | 64):
                add("encrypted_entry", "Encrypted entry cannot be inspected beyond metadata", entry)
            if info.file_size > limits.max_member_bytes:
                add("member_size_limit", f"{info.file_size} declared bytes exceeds {limits.max_member_bytes}", entry)
            if info.file_size and (info.compress_size == 0 or info.file_size * ratio.denominator > ratio.numerator * info.compress_size):
                add("ratio_limit", f"Declared expansion ratio exceeds {limits.max_ratio:g}", entry)

    exact = {}
    prefixes = {}
    files = {}
    # Prefix tuples take quadratic space in path depth. Already-rejected deep
    # entries must not enter that index (or its matching pass below).
    indexed_entries = [entry for entry in entries if entry["depth"] <= limits.max_depth]
    for entry in indexed_entries:
        key = entry["parts"]
        prior = exact.get(key)
        if prior is not None:
            conflict = entry["directory"] != prior["directory"]
            add("file_directory_conflict" if conflict else "duplicate_path",
                "Target is already declared by another member", entry, prior)
        else:
            exact[key] = entry
        # Include implicit directories to detect aliases in parent components.
        for length in range(1, len(key) + 1):
            portable = entry["portable"][:length]
            raw = key[:length]
            previous = prefixes.get(portable)
            if previous is not None and previous[0] != raw:
                add("portable_collision", "Case, Unicode normalization or trailing-character target alias", entry, previous[1])
                break
            prefixes.setdefault(portable, (raw, entry))
        if not entry["directory"]:
            files.setdefault(entry["portable"], entry)

    for entry in indexed_entries:
        key = entry["portable"]
        for length in range(1, len(key)):
            prior = files.get(key[:length])
            if prior is not None:
                add("file_directory_conflict", "A parent directory is declared as a file", entry, prior)
                break
        prior = files.get(key)
        if entry["directory"] and prior is not None and prior["parts"] != entry["parts"]:
            add("file_directory_conflict", "Portable target is declared as both file and directory", entry, prior)

    findings.sort(key=lambda f: (f["member"] or 0, f["code"], f.get("related_member", 0)))
    return {"schema_version": 1, "archive": str(path),
            "status": "findings" if findings else "clean", "limits": asdict(limits),
            "summary": {"members": len(entries), "declared_bytes": total,
                        "compressed_bytes": compressed, "findings": len(findings)},
            "findings": findings}
