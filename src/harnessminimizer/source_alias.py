"""Match sanitizer source locations across verified copies of a source file."""

import filecmp
import json
from pathlib import Path
import posixpath
import re


SOURCE_ALIASES_MARKER = "HARNESSMINIMIZER_SOURCE_ALIASES="
_PATTERN_PATH = re.compile(r"(?P<path>/(?:\\.|[^:\\])+):\d+(?::\d+)?")
_OUTPUT_LOCATION = re.compile(r"(?P<path>/[^\s:]+):\d+(?::\d+)?")


class SourceAliases:
    """Approved path pairs; only the original plugin check may learn new ones."""

    def __init__(self, pairs=(), *, allow_verification: bool = False):
        self.pairs = {tuple(sorted(pair)) for pair in pairs}
        self.allow_verification = allow_verification

    @classmethod
    def from_json(cls, text: str, *, allow_verification: bool = False):
        pairs = json.loads(text)
        if not isinstance(pairs, list) or any(
            not isinstance(pair, list) or len(pair) != 2
            or any(not isinstance(path, str) or not path.startswith("/") for path in pair)
            for pair in pairs
        ):
            raise ValueError("Source aliases must be a list of absolute path pairs")
        return cls(pairs, allow_verification=allow_verification)

    def to_json(self) -> str:
        return json.dumps(sorted(self.pairs))

    def accepts(self, reference: str, candidate: str) -> bool:
        pair = tuple(sorted((reference, candidate)))
        if pair in self.pairs:
            return True
        if not self.allow_verification or Path(reference).name != Path(candidate).name:
            return False
        try:
            if not filecmp.cmp(reference, candidate, shallow=False):
                return False
        except OSError:
            return False
        self.pairs.add(pair)
        return True


def _reference_path(pattern: str) -> str | None:
    """Recover a literal source path from the patterns recorded by the runner."""
    match = _PATTERN_PATH.search(pattern)
    if match is None:
        return None
    escaped_path = match.group("path")
    path = re.sub(r"\\(.)", r"\1", escaped_path)
    if re.escape(path) == escaped_path:
        return path
    # The UBSan SUMMARY fallback is stored without re.escape. Restrict this
    # form to plain path characters rather than interpreting arbitrary regex.
    if (
        pattern.startswith("SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ")
        and re.fullmatch(r"/[A-Za-z0-9_./+~-]+", escaped_path)
    ):
        return escaped_path
    return None


def _matches_verified_alias(
    pattern: str, text: str, *, fullmatch: bool, aliases: SourceAliases,
) -> bool:
    reference = _reference_path(pattern)
    location = _OUTPUT_LOCATION.search(text)
    if reference is None or location is None:
        return False

    candidate = location.group("path")
    if reference == candidate:
        return False

    normalized = text[:location.start("path")] + reference + text[location.end("path"):]
    match = re.fullmatch(pattern, normalized) if fullmatch else re.search(pattern, normalized)
    return match is not None and aliases.accepts(reference, candidate)


def matches_crash_pattern(
    pattern: str, output: str, aliases: SourceAliases | None = None,
) -> bool:
    if re.search(pattern, output) is not None:
        return True
    if aliases is None:
        aliases = SourceAliases(allow_verification=True)
    # Only a sanitizer report can establish a crash-site alias. The error
    # wording and source coordinates remain subject to the original regex.
    return any(
        _matches_verified_alias(pattern, line, fullmatch=False, aliases=aliases)
        for line in output.splitlines()
        if "runtime error:" in line or "SUMMARY: UndefinedBehaviorSanitizer:" in line
    )


_RUST_COORD_RE = re.compile(r"^(?P<path>.+\.rs):(?P<line>\d+)(?::(?P<col>\d+))?$")


def _parse_literal_rs_coord(text: str) -> tuple[str, int, int | None] | None:
    match = _RUST_COORD_RE.fullmatch(text.strip())
    if not match:
        return None
    col = match.group("col")
    return match.group("path"), int(match.group("line")), (int(col) if col is not None else None)


def _parse_pattern_rs_coord(pattern: str) -> tuple[str, int, int | None] | None:
    unescaped = re.sub(r"\\(.)", r"\1", pattern)
    if re.escape(unescaped) != pattern:
        return None
    return _parse_literal_rs_coord(unescaped)


def _matches_equivalent_rust_location(pattern: str, location: str) -> bool:
    orig = _parse_pattern_rs_coord(pattern)
    cand = _parse_literal_rs_coord(location)
    if orig is None or cand is None:
        return False
    orig_path, orig_line, orig_col = orig
    cand_path, cand_line, cand_col = cand
    if orig_line != cand_line:
        return False
    if orig_col is not None and cand_col is not None and orig_col != cand_col:
        return False
    norm_orig = posixpath.normpath(orig_path.replace("\\", "/"))
    norm_cand = posixpath.normpath(cand_path.replace("\\", "/"))
    if norm_orig.startswith("/") and norm_cand.startswith("/"):
        return norm_orig == norm_cand
    rel_orig = norm_orig.lstrip("/")
    rel_cand = norm_cand.lstrip("/")
    if not rel_orig or not rel_cand:
        return False
    return (
        rel_orig == rel_cand
        or rel_orig.endswith("/" + rel_cand)
        or rel_cand.endswith("/" + rel_orig)
    )


def matches_crash_location(
    pattern: str, location: str, aliases: SourceAliases | None = None,
) -> bool:
    if re.fullmatch(pattern, location) is not None:
        return True
    if _matches_equivalent_rust_location(pattern, location):
        return True
    if aliases is None:
        aliases = SourceAliases(allow_verification=True)
    return _matches_verified_alias(
        pattern, location, fullmatch=True, aliases=aliases,
    )
