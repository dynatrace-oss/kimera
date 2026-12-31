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

import re
from datetime import datetime
from ipaddress import IPv6Address
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

_NonBlank = Annotated[str, Field(pattern=r"\S")]
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_REGISTRY = re.compile(rf"(?:{_LABEL}(?:\.{_LABEL})*|\[(?P<ipv6>[a-fA-F0-9:]+)\])(?::[0-9]+)?")
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REFERENCE = re.compile(
    rf"(?P<path>{_COMPONENT}(?:/{_COMPONENT})*)(?::[\w][\w.-]{{0,127}})?"
    r"@(?P<digest>sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})",
    re.ASCII,
)
_MAX_REPOSITORY_PATH = 255


class WorkloadIdentity(BaseModel):
    """One container at one instant, with its declared image and unmodified runtime image ID."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    cluster: _NonBlank
    namespace: _NonBlank
    workload_kind: _NonBlank
    workload_name: _NonBlank
    workload_uid: _NonBlank
    pod_name: _NonBlank
    pod_uid: _NonBlank
    container_name: _NonBlank
    observed_at: AwareDatetime
    declared_image: _NonBlank
    image_id: str | None = None

    @field_validator("observed_at")
    @classmethod
    def _freeze_offset(cls, value: datetime) -> datetime:
        # A fixed offset keeps repeated wall times distinct across a daylight-saving transition.
        return datetime.fromisoformat(value.isoformat())

    @property
    def registry_digest(self) -> str | None:
        """Return the digest in a pullable runtime reference, or None for a tag or opaque ID."""
        reference = (self.image_id or "").removeprefix("docker-pullable://")
        return registry_reference_digest(reference)


def registry_reference_digest(reference: str) -> str | None:
    """Extract a digest from a pullable image reference without a runtime scheme."""
    first, slash, rest = reference.partition("/")
    if slash and (first == "localhost" or "." in first or ":" in first or first.lower() != first):
        registry = _REGISTRY.fullmatch(first)
        if not registry:
            return None
        if ipv6 := registry["ipv6"]:
            try:
                IPv6Address(ipv6)
            except ValueError:
                return None
        reference = rest
    match = _REFERENCE.fullmatch(reference)
    if match and len(match["path"]) <= _MAX_REPOSITORY_PATH:
        return match["digest"]
    return None
