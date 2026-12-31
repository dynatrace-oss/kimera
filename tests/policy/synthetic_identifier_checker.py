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

import ast
import base64
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import yaml

_URL = re.compile(r"https?://[^\s\"'\])}]+")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_SERVICE_ACCOUNT = re.compile(r"\bsystem:serviceaccount:[^\s\"':,]+:[^\s\"',]+\b")
_ARN = re.compile(r"\barn:aws:[^\s\"',]+")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_DYNATRACE_TOKEN = re.compile(r"\bdt0c01\.[A-Za-z0-9]+\.[A-Za-z0-9]+\b")
_CLOUD_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_SHA256_HEX = re.compile(r"\b[0-9a-fA-F]{64}\b")
_RAW_ED25519_KEY = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_APPROVAL_HEX_CONTEXT = re.compile(
    r"approval|fingerprint|\bkid\b|(?:profile|artifact)[_-]?digest", re.IGNORECASE
)
_APPROVAL_ARTIFACT_CONTEXT = re.compile(r"approval|artifact|\bjws\b", re.IGNORECASE)
_ASSIGNMENT = re.compile(
    r"(?:^|[\s{,])(?:-\s*)?[\"']?([A-Za-z_][A-Za-z0-9_-]*)[\"']?\s*[:=]\s*[\"']?([^\"'\s,}]+)"
)
_ENVIRONMENT_KEYS = frozenset(
    "cluster clustername context namespace namespacename username user caller account "
    "tenant origin".split()
)
_ENVIRONMENT_URL_KEY = re.compile(
    r"origin|server|tenant|endpoint|kubeconfig|cluster", re.IGNORECASE
)
_KEYED_VALUE_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*[\"']?\s*[:=]\s*[\"']?$")
_UUID_KEY = re.compile(r"uid|run_?id|operation_?id", re.IGNORECASE)
_SECRET_KEYS = set(
    "apikey apitoken bearertoken clientsecret kubeconfigdata password secret token".split()
)
_TENANT_HOST_SUFFIXES = (
    ".live.dynatrace.com",
    ".apps.dynatrace.com",
    ".dynatrace-managed.com",
)
_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
_PLACEHOLDER_MARKERS = ("example", "placeholder", "dummy", "redacted", "test")
_SCALAR_NULLS = {"null", "true", "false", "none", "~"}


class SyntheticIdentifierFinding(NamedTuple):
    """One non-corpus environment-looking identifier or token-shaped value."""

    path: Path
    line: int
    identifier: str
    reason: str

    def __str__(self) -> str:
        """Format the finding with its path and line for policy-check output."""
        return f"{self.path}:{self.line}: {self.reason}: {self.identifier}"


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


def _load_corpus(corpus_path: Path) -> tuple[set[str], bool]:
    loaded = yaml.safe_load(corpus_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"synthetic identifier corpus must be a mapping: {corpus_path}")
    approved = loaded.get("approved", {})
    reservations = loaded.get("documentation_reservations", {})
    allow_invalid = isinstance(reservations, dict) and reservations.get("invalid_dns_names") is True
    return set(_strings(approved)), allow_invalid


def _clean(value: str) -> str:
    return value.strip().strip("\"'").rstrip(".,;)]}")


def _normalized_key(value: str) -> str:
    return value.lower().replace("_", "").replace("-", "")


def _sequential_zero_uuid(value: str) -> bool:
    compact = value.replace("-", "").lower()
    return compact.startswith("0" * 20) or value.startswith("00000000-0000-4000-8000-")


def _documentation_dns(value: str, allow_invalid: bool) -> bool:
    if "://" in value:
        host = urlsplit(value).hostname
    else:
        host = value.split("/", 1)[0].split(":", 1)[0]
    return allow_invalid and host is not None and host.endswith(".invalid")


def _approved(value: str, corpus: set[str], allow_invalid: bool) -> bool:
    return value in corpus or _documentation_dns(value, allow_invalid)


def _placeholder_secret(value: str, corpus: set[str]) -> bool:
    lowered = value.lower()
    return value in corpus or any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _tenant_host(value: str) -> bool:
    host = urlsplit(value).hostname if "://" in value else value.split("/", 1)[0]
    return host is not None and host.endswith(_TENANT_HOST_SUFFIXES)


def _canonical_raw_ed25519_key(value: str) -> bool:
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError):
        return False
    return len(decoded) == 32 and base64.b64encode(decoded).decode("ascii") == value


def _eddsa_compact_shape(value: str) -> bool:
    segments = value.split(".")
    return len(segments) == 3 and len(segments[2]) == 86


def _scan_lines(
    path: Path,
    lines: Iterable[tuple[int, str]],
    corpus: set[str],
    allow_invalid: bool,
) -> Iterator[SyntheticIdentifierFinding]:
    emitted: set[tuple[int, str, str]] = set()

    def emit(
        line_number: int, identifier: str, reason: str
    ) -> Iterator[SyntheticIdentifierFinding]:
        key = (line_number, identifier, reason)
        if key not in emitted:
            emitted.add(key)
            yield SyntheticIdentifierFinding(path, line_number, identifier, reason)

    for line_number, line in lines:
        if _ENVIRONMENT_URL_KEY.search(line):
            for match in _URL.finditer(line):
                url = _clean(match.group(0))
                keyed = _KEYED_VALUE_PREFIX.search(line[: match.start()]) is not None
                if not _approved(url, corpus, allow_invalid) and (keyed or _tenant_host(url)):
                    yield from emit(line_number, url, "non-corpus environment URL")

        if _UUID_KEY.search(line):
            for match in _UUID.finditer(line):
                identifier = match.group(0)
                if identifier not in corpus and not _sequential_zero_uuid(identifier):
                    yield from emit(line_number, identifier, "non-corpus UUID identifier")

        for match in _SERVICE_ACCOUNT.finditer(line):
            identifier = _clean(match.group(0))
            if identifier not in corpus:
                yield from emit(line_number, identifier, "non-corpus caller identity")

        for match in _ARN.finditer(line):
            identifier = _clean(match.group(0))
            if identifier not in corpus:
                yield from emit(line_number, identifier, "non-corpus account identifier")

        approval_artifact_context = _APPROVAL_ARTIFACT_CONTEXT.search(line) is not None
        for match in _JWT.finditer(line):
            identifier = match.group(0)
            if approval_artifact_context or _eddsa_compact_shape(identifier):
                if identifier not in corpus:
                    yield from emit(line_number, identifier, "non-corpus approval artifact")
            elif not _placeholder_secret(identifier, corpus):
                yield from emit(line_number, identifier, "token-shaped JWT")

        if _APPROVAL_HEX_CONTEXT.search(line):
            for match in _SHA256_HEX.finditer(line):
                identifier = match.group(0)
                if identifier not in corpus:
                    yield from emit(
                        line_number,
                        identifier,
                        "non-corpus approval fingerprint or digest",
                    )

        for match in _RAW_ED25519_KEY.finditer(line):
            identifier = match.group(0)
            if identifier not in corpus and _canonical_raw_ed25519_key(identifier):
                yield from emit(line_number, identifier, "non-corpus approval public key")

        for match in _PRIVATE_KEY_BLOCK.finditer(line):
            yield from emit(line_number, match.group(0), "private key material")

        for pattern, reason in (
            (_DYNATRACE_TOKEN, "token-shaped Dynatrace credential"),
            (_CLOUD_ACCESS_KEY, "token-shaped cloud access key"),
        ):
            for match in pattern.finditer(line):
                identifier = match.group(0)
                if not _placeholder_secret(identifier, corpus):
                    yield from emit(line_number, identifier, reason)

        for assignment in _ASSIGNMENT.finditer(line):
            key, raw_value = assignment.groups()
            value = _clean(raw_value)
            normalized_key = _normalized_key(key)
            if (
                value.lower() in _SCALAR_NULLS
                or value.endswith(("(", "[", "{"))
                or _normalized_key(value) == normalized_key
            ):
                continue
            if normalized_key in _SECRET_KEYS:
                if len(value) >= 8 and not _placeholder_secret(value, corpus):
                    yield from emit(line_number, value, "non-corpus credential value")
            elif normalized_key in _ENVIRONMENT_KEYS:
                if value and not _approved(value, corpus, allow_invalid):
                    yield from emit(line_number, value, "non-corpus environment identifier")


def _scan_file(
    path: Path,
    text: str,
    corpus: set[str],
    allow_invalid: bool,
) -> Iterator[SyntheticIdentifierFinding]:
    yield from _scan_lines(path, enumerate(text.splitlines(), start=1), corpus, allow_invalid)


def _target_key(targets: list[ast.expr]) -> str | None:
    for target in targets:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
    return None


def _walk_value(node: ast.AST, key: str | None) -> Iterator[tuple[str | None, str, int]]:
    """Apply a key context only to a literal that is the direct assigned value."""
    static_joined = isinstance(node, ast.JoinedStr) and not any(
        isinstance(part, ast.FormattedValue) for part in node.values
    )
    if isinstance(node, ast.Constant) or static_joined:
        yield from _walk_literals(node, key)
    else:
        yield from _walk_literals(node, None)


def _walk_literals(node: ast.AST, key: str | None) -> Iterator[tuple[str | None, str, int]]:
    """Yield each string constant with its nearest key context and start line."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            yield key, node.value, node.lineno
        return
    if isinstance(node, ast.Assign):
        value_key = _target_key(node.targets) or key
        yield from _walk_value(node.value, value_key)
        for target in node.targets:
            yield from _walk_literals(target, None)
        return
    if isinstance(node, ast.AnnAssign):
        if node.value is not None:
            yield from _walk_value(node.value, _target_key([node.target]) or key)
        return
    if isinstance(node, ast.keyword):
        yield from _walk_value(node.value, node.arg or key)
        return
    if isinstance(node, ast.Dict):
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            child_key = key
            if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                child_key = key_node.value
            if key_node is not None:
                yield from _walk_literals(key_node, None)
            yield from _walk_value(value_node, child_key)
        return
    for child in ast.iter_child_nodes(node):
        yield from _walk_literals(child, key)


def _scan_python(
    path: Path,
    text: str,
    corpus: set[str],
    allow_invalid: bool,
) -> Iterator[SyntheticIdentifierFinding]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        yield from _scan_file(path, text, corpus, allow_invalid)
        return

    literals = list(_walk_literals(tree, None))
    virtual_lines: list[tuple[int, str]] = []
    for key, value, start_line in literals:
        for offset, content in enumerate(value.splitlines() or [""]):
            number = start_line + offset
            virtual_lines.append((number, f"{key}: {content}" if key else content))

    findings = list(_scan_lines(path, virtual_lines, corpus, allow_invalid))
    seen = {(finding.line, finding.identifier) for finding in findings}

    # Context-free pass: shapes that are sensitive in any literal position.
    for _key, value, start_line in literals:
        for offset, content in enumerate(value.splitlines() or [""]):
            number = start_line + offset
            extras: list[tuple[str, str]] = []
            for match in _UUID.finditer(content):
                identifier = match.group(0)
                if identifier not in corpus and not _sequential_zero_uuid(identifier):
                    extras.append((identifier, "non-corpus UUID identifier"))
            for match in _URL.finditer(content):
                url = _clean(match.group(0))
                if not _approved(url, corpus, allow_invalid) and _tenant_host(url):
                    extras.append((url, "non-corpus tenant URL"))
            for identifier, reason in extras:
                if (number, identifier) not in seen:
                    seen.add((number, identifier))
                    findings.append(SyntheticIdentifierFinding(path, number, identifier, reason))

    yield from sorted(findings, key=lambda finding: (finding.line, finding.identifier))


def scan_paths(paths: list[Path], *, corpus_path: Path) -> Iterator[SyntheticIdentifierFinding]:
    """Scan text files for environment identifiers outside the approved synthetic corpus."""
    corpus, allow_invalid = _load_corpus(corpus_path)
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix in _PYTHON_SUFFIXES:
            yield from _scan_python(path, text, corpus, allow_invalid)
        else:
            yield from _scan_file(path, text, corpus, allow_invalid)
