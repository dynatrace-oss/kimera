# Copyright 2026 Dynatrace LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import asyncio
import json
import re
from collections.abc import Hashable
from functools import cache
from pathlib import Path
from typing import Literal

import yaml
from yaml.nodes import MappingNode

CHANGELOG = "CHANGELOG.md"
PATH_SEGMENT = r"(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*)"
REPO_PATH = rf"^{PATH_SEGMENT}(?:/{PATH_SEGMENT})*$"
_SEGMENT = rf"(?:{PATH_SEGMENT}|\*(?:\.{PATH_SEGMENT})?)"
RESERVATION = rf"^(?:\*\*|{_SEGMENT}(?:/{_SEGMENT})*(?:/\*\*)?)$"
_UNRELEASED = re.compile(r"^## \[Unreleased\](?:\[[^\]\r\n]+\])?$")
_GROUPS = {"Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"}


def reservation_parts(pattern: str) -> list[str]:
    """Parse a reservation into segment patterns with an implicit subtree."""
    if not re.fullmatch(RESERVATION, pattern):
        raise ValueError(f"unsupported reservation: {pattern}")
    parts = pattern.split("/")
    return parts[:-1] if parts[-1] == "**" else parts


def validate_reservation(pattern: str) -> str:
    """Return a path after checking its reservation syntax."""
    reservation_parts(pattern)
    return pattern


def overlaps(left: str, right: str) -> bool:
    """Check whether two reservations could cover the same path."""
    for a, b in zip(reservation_parts(left), reservation_parts(right), strict=False):
        if a == b or a == "*" or b == "*":
            continue
        if a.startswith("*") and b.startswith("*"):
            if a.endswith(b[1:]) or b.endswith(a[1:]):
                continue
        elif a.startswith("*") and b.endswith(a[1:]) or b.startswith("*") and a.endswith(b[1:]):
            continue
        return False
    return True


def covers(pattern: str, path: str) -> bool:
    """Check whether a repository path is inside a reservation."""
    parts, actual = reservation_parts(pattern), path.split("/")
    return len(parts) <= len(actual) and all(
        p == a or p.startswith("*") and a.endswith(p[1:])
        for p, a in zip(parts, actual, strict=False)
    )


async def _git_output(*args: str) -> tuple[int, bytes, bytes]:
    process = await asyncio.create_subprocess_exec(
        "git",
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    return await process.wait(), stdout, stderr


def _git(*args: str, allowed: tuple[int, ...] = (0,)) -> tuple[int, bytes]:
    status, stdout, stderr = asyncio.run(_git_output(*args))
    if status not in allowed:
        message = (stderr or stdout).decode(errors="replace").strip()
        raise ValueError(f"git {args[0]} failed: {message}")
    return status, stdout


def repo_root() -> Path:
    """Return the root of the current Git working tree."""
    return Path(_git("rev-parse", "--show-toplevel")[1].decode().rstrip("\n")).resolve()


@cache
def commit(revision: str) -> str:
    """Resolve a revision expression to a commit."""
    _, stdout = _git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
    return stdout.decode().strip()


@cache
def ancestor(before: str, after: str) -> bool:
    """Check ancestry of two resolved commit IDs."""
    return _git("merge-base", "--is-ancestor", before, after, allowed=(0, 1))[0] == 0


def integration_range(
    base_ref: str, head_ref: str | None, push: bool
) -> tuple[str | None, str | None]:
    """Resolve the pre-change and candidate trees supplied by local use or CI."""
    if push and re.fullmatch(r"0{40}|0{64}", base_ref):
        raise ValueError("branch-create push has no integration base")
    try:
        base = commit(base_ref)
    except ValueError as error:
        if not push:
            raise
        raise ValueError(f"unresolvable integration base: {base_ref}") from error
    head = commit(head_ref) if head_ref else None
    if base and head and not ancestor(base, head):
        raise ValueError("integration base is not an ancestor of the proposed head")
    return base, head


def evidence(root: Path, relative: str, kind: str, *, nonempty: bool = True) -> Path:
    """Locate a regular file without following a reference outside its directory."""
    try:
        path = (root / relative).resolve()
    except RuntimeError as error:
        raise ValueError(f"unresolvable {kind}: {relative}") from error
    directory = root / Path(relative).parent
    if not path.is_relative_to(directory) or not path.is_file():
        raise ValueError(f"missing {kind}: {relative}")
    if nonempty and path.stat().st_size == 0:
        raise ValueError(f"empty {kind}: {relative}")
    return path


def _unique_pairs(pairs: list[tuple[Hashable, object]], label: str) -> dict[Hashable, object]:
    mapping: dict[Hashable, object] = {}
    for key, value in pairs:
        if key in mapping:
            raise ValueError(f"duplicate {label} key: {key}")
        mapping[key] = value
    return mapping


class UniqueLoader(yaml.SafeLoader):
    """Reject repeated keys at any depth."""

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, object]:
        """Build a string-keyed mapping without overwriting entries."""
        pairs = self.construct_pairs(node, deep=deep)
        if any(not isinstance(key, str) for key, _ in pairs):
            raise ValueError("YAML mapping keys must be strings")
        return _unique_pairs(pairs, "YAML")


def load_yaml(path: Path) -> object:
    """Read YAML with only safe tags and unique mapping keys."""
    loader = UniqueLoader(path.read_text(encoding="utf-8"))
    try:
        contents: object = loader.get_single_data()
        return contents
    finally:
        loader.dispose()


def load_json(path: Path) -> object:
    """Read JSON without overwriting repeated keys."""
    contents: object = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=lambda pairs: _unique_pairs(pairs, "JSON"),
    )
    return contents


def check_gate_log(root: Path, relative: str) -> None:
    """Check that the referenced log recorded a complete passing run."""
    log = evidence(root, relative, "gate log").read_text(encoding="utf-8").splitlines()
    statuses = {line for line in log if line.startswith("CMD_EXIT=")}
    if (
        log[-1:] != ["EXIT=0"]
        or statuses != {"CMD_EXIT=0"}
        or not any(line.startswith("REV:") and line[4:].strip() for line in log)
    ):
        raise ValueError("handoff gate log does not report a passing run")


@cache
def changed_paths(before: str, after: str) -> tuple[str, ...]:
    """List paths changed between two resolved commits, including both rename sides."""
    _, out = _git(
        "diff",
        "--name-only",
        "-z",
        "--no-renames",
        "--no-ext-diff",
        "--no-relative",
        before,
        after,
        "--",
    )
    return tuple(path for path in out.decode(errors="surrogateescape").split("\0") if path)


@cache
def _intervening(start: str, tip: str) -> list[tuple[str, str]]:
    _, revisions = _git("rev-list", "--parents", "--ancestry-path", f"{start}..{tip}")
    commits = [line.split() for line in revisions.decode().splitlines()]
    route = {start, *(entry[0] for entry in commits)}
    return [(next(p for p in parents if p in route), rev) for rev, *parents in commits]


def check_reservation_changes(
    ticket: str,
    paths: list[str],
    exclusive_changelog: bool,
    start: str,
    tip: str,
    *,
    scope: Literal["integration", "candidate"] | None,
) -> None:
    """Check ancestry and, for the given scope, changes to reserved paths."""
    if not ancestor(start, tip):
        raise ValueError(f"{ticket}: base is not an ancestor of integration")
    if scope is None or start == tip or not paths:
        return
    comparisons = [(start, tip)] if scope == "candidate" else _intervening(start, tip)
    for before, after in comparisons:
        for path in changed_paths(before, after):
            claims = [pattern for pattern in paths if covers(pattern, path)]
            if not claims:
                continue
            shared = path == CHANGELOG and all(p == CHANGELOG for p in claims)
            if not (shared and not exclusive_changelog and changelog_additions(before, after)):
                raise ValueError(f"{ticket}: reserved path changed in {scope}: {path}")


def _unreleased(lines: list[str]) -> tuple[list[str], list[str], dict[str, list[str]]]:
    starts = [i for i, line in enumerate(lines) if _UNRELEASED.fullmatch(line.rstrip("\r\n"))]
    if len(starts) != 1:
        raise ValueError("expected one Unreleased section")
    start = starts[0]
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    sections: dict[str, list[str]] = {"": []}
    current = ""
    for line in lines[start + 1 : end]:
        if line.startswith("### "):
            current = line[4:].rstrip("\r\n")
            if current not in _GROUPS or current in sections:
                raise ValueError("invalid Unreleased change group")
            sections[current] = [line]
        else:
            sections[current].append(line)
    return lines[: start + 1], lines[end:], sections


def _additions(original: list[str], updated: list[str], group: str) -> int:
    cursor = 0
    additions = 0
    for line in updated:
        if cursor < len(original) and line == original[cursor]:
            cursor += 1
        elif group and re.fullmatch(r"- \S[^\r\n]*\r?\n?", line):
            additions += 1
        elif line.strip():
            raise ValueError("not a changelog addition")
    if cursor != len(original):
        raise ValueError("existing changelog lines changed")
    return additions


@cache
def changelog_additions(before: str, after: str) -> bool:
    """Allow only independent additions to regular-file Unreleased entries."""
    modes = [
        _git("ls-tree", "--full-tree", rev, "--", CHANGELOG)[1].partition(b" ")[0]
        for rev in (before, after)
    ]
    if modes[0] != modes[1] or modes[0] not in {b"100644", b"100755"}:
        return False
    first, second = [
        _git("show", f"{rev}:{CHANGELOG}")[1].decode(errors="surrogateescape").splitlines(True)
        for rev in (before, after)
    ]
    try:
        prefix, suffix, old = _unreleased(first)
        new_prefix, new_suffix, new = _unreleased(second)
        if (prefix, suffix) != (new_prefix, new_suffix) or list(old) != [
            group for group in new if group in old
        ]:
            return False
        counts = {
            group: _additions(
                old[group] if group in old else [], lines if group in old else lines[1:], group
            )
            for group, lines in new.items()
        }
        return sum(counts.values()) > 0 and all(counts[group] for group in new.keys() - old.keys())
    except ValueError:
        return False
