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

import pytest

from kimera.mcp.runs.identity import IdentityError, VerifiedClaims, derive_subject


@pytest.mark.parametrize("arg_name", ["subject", "sub", "user", "user_id", "OWNER", "principal"])
def test_subject_never_taken_from_tool_arguments(arg_name: str) -> None:
    with pytest.raises(IdentityError, match=arg_name.lower()):
        derive_subject(
            server_subject="svc-kimera",
            claims=VerifiedClaims(sub="alice"),
            tool_arguments={arg_name: "mallory", "recipe_ref": "unguard-egress"},
        )


def test_missing_sub_claim_does_not_fall_back_to_server_subject() -> None:
    with pytest.raises(IdentityError, match="no sub claim"):
        derive_subject(
            server_subject="svc-kimera",
            claims=VerifiedClaims(sub=None),
            tool_arguments={},
        )


@pytest.mark.parametrize("empty", ["", "   "])
def test_empty_subject_rejected_from_server_config(empty: str) -> None:
    with pytest.raises(IdentityError, match="empty"):
        derive_subject(server_subject=empty, claims=None, tool_arguments={})


@pytest.mark.parametrize("empty", ["", "\t"])
def test_empty_sub_claim_rejected(empty: str) -> None:
    with pytest.raises(IdentityError, match="empty"):
        derive_subject(
            server_subject="svc-kimera", claims=VerifiedClaims(sub=empty), tool_arguments={}
        )


def test_verified_claim_takes_precedence_over_server_subject() -> None:
    subject = derive_subject(
        server_subject="svc-kimera",
        claims=VerifiedClaims(sub="alice@example.com"),
        tool_arguments={"recipe_ref": "unguard-egress"},
    )
    assert subject == "alice@example.com"


def test_no_subject_source_raises() -> None:
    with pytest.raises(IdentityError, match="no subject source"):
        derive_subject(server_subject=None, claims=None, tool_arguments={})
