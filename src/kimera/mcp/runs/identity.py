# Copyright 2025 Dynatrace LLC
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

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict

# Argument names a caller could use to pass an identity into a tool call.
_IDENTITY_ARGUMENT_NAMES = frozenset(
    {"subject", "sub", "user", "user_id", "principal", "identity", "owner"}
)


class IdentityError(Exception):
    """Raised when no trustworthy authenticated subject can be derived."""


class VerifiedClaims(BaseModel):
    """Token claims that a verifier already checked. A None sub means the claim is absent."""

    model_config = ConfigDict(frozen=True)

    sub: str | None = None


def derive_subject(
    *,
    server_subject: str | None,
    claims: VerifiedClaims | None,
    tool_arguments: Mapping[str, object],
) -> str:
    """Return the authenticated subject for a tool call.

    Verified claims take precedence over the server-configured subject.

    Args:
        server_subject: Subject from server config (stdio transport), or None.
        claims: Verified claims (HTTP transport), or None.
        tool_arguments: Arguments of the tool call. Identity arguments are rejected.

    Returns:
        The non-empty authenticated subject.

    Raises:
        IdentityError: On an identity argument, a missing sub claim, no subject source,
            or an empty subject.
    """
    smuggled = sorted({name.lower() for name in tool_arguments} & _IDENTITY_ARGUMENT_NAMES)
    if smuggled:
        raise IdentityError(f"identity must not be passed in tool arguments: {', '.join(smuggled)}")
    if claims is not None:
        if claims.sub is None:
            raise IdentityError("verified claims carry no sub claim")
        subject = claims.sub
    elif server_subject is not None:
        subject = server_subject
    else:
        raise IdentityError("no subject source: neither verified claims nor server config")
    if not subject.strip():
        raise IdentityError("authenticated subject is empty")
    return subject
