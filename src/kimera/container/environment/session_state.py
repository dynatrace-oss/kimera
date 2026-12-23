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

import json
from datetime import datetime
from pathlib import Path

from kimera.domain.approval import ApprovalGrant
from kimera.domain.mutation import MutationFamily

from .approval_state import append_approval_consumption
from .state_store import StateStore
from .utc_format import format_utc_instant


def write_initial_state(
    store: StateStore,
    *,
    cluster_uid: str,
    namespace_uid: str,
    run_id: str,
    profile_digest: str,
    username: str,
    now: datetime,
    approval: ApprovalGrant | None = None,
) -> None:
    """Write initial run, journal, baseline, and approval-consumption documents."""
    environment_dir = store.ensure_environment_dir(cluster_uid, namespace_uid)
    if approval is not None:
        append_approval_consumption(
            store,
            cluster_uid=cluster_uid,
            namespace_uid=namespace_uid,
            grant=approval,
            run_id=run_id,
            now=now,
        )
    opened_at = format_utc_instant(now)
    common = {
        "run_id": run_id,
        "cluster_uid": cluster_uid,
        "namespace_uid": namespace_uid,
        "profile_digest": profile_digest,
    }
    run_document = {
        "schema_version": 1,
        **common,
        "creator_username": username,
        "opened_at": opened_at,
    }
    if approval is not None:
        run_document["approval_scope"] = {
            "families": [
                family.value for family in MutationFamily if family in approval.payload.families
            ],
            "max_operations": approval.payload.max_operations,
        }
        run_document["approval_evidence"] = {
            "artifact_digest": approval.artifact_digest,
            "nonce": approval.payload.nonce,
            "key_fingerprint": approval.key_fingerprint,
            "not_before": format_utc_instant(approval.payload.not_before),
            "expires_at": format_utc_instant(approval.payload.expires_at),
        }
    documents = {
        "run.json": run_document,
        "journal.json": {"schema_version": 3, **common, "operations": []},
        "baseline.json": {
            "schema_version": 1,
            **common,
            "captured_at": opened_at,
            "objects": [],
            "measurements": {},
        },
    }
    for file_name, document in documents.items():
        payload = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        store.write_bytes(environment_dir / file_name, payload)


def read_creator_username(state_root: Path, *, cluster_uid: str, namespace_uid: str) -> str | None:
    """Read the durable run creator username."""
    try:
        store = StateStore(state_root)
        path = store.environment_dir(cluster_uid, namespace_uid) / "run.json"
        document = json.loads(store.read_bytes(path).decode("utf-8"))
    except Exception:
        return None
    username = document.get("creator_username") if isinstance(document, dict) else None
    return username if isinstance(username, str) else None
