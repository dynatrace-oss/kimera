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

from collections.abc import Callable

from ...domain.journal import OperationRecord
from ..core.journal import (
    cleanup_matching,
    mark_manual_recovery,
    record_applied,
    record_failed,
    record_intent,
)
from ..core.logger import SecurityLogger


def patch_deployment_with_legacy_journal(
    *,
    exploit_type: str,
    service: str,
    namespace: str,
    target_uid: str | None,
    write: Callable[[], bool],
) -> bool:
    """Run one legacy deployment mutation with its historical journal transitions."""
    operation_id = record_intent(
        "make_vulnerable",
        exploit_type,
        service,
        namespace,
        target_uid=target_uid,
    )
    if write():
        record_applied(operation_id, "patched")
        return True
    record_failed(operation_id, "patch failed")
    return False


def delete_network_policy_with_legacy_journal(
    *,
    exploit_type: str,
    service: str,
    namespace: str,
    target_uid: str | None,
    resource_version: str | None,
    write: Callable[[], bool],
) -> None:
    """Run one legacy NetworkPolicy delete with per-policy journal transitions."""
    operation_id = record_intent(
        "make_vulnerable",
        exploit_type,
        service,
        namespace,
        target_uid=target_uid,
        resource_version=resource_version,
    )
    if write():
        record_applied(operation_id, "deleted")
    else:
        record_failed(operation_id, "delete conflict")


def mutate_rbac_with_legacy_journal(
    *,
    exploit_type: str,
    service: str,
    namespace: str,
    target_uid: str | None,
    sa_name: str,
    role_name: str,
    binding_name: str,
    create_service_account: Callable[[], object],
    create_role: Callable[[], object],
    create_role_binding: Callable[[], object],
    patch_deployment: Callable[[], bool],
    track_created: Callable[[str], None],
    logger: SecurityLogger,
) -> bool:
    """Run the legacy RBAC mutation sequence with its aggregate journal shape."""
    operation_id = record_intent(
        "make_vulnerable",
        exploit_type,
        service,
        namespace,
        target_uid=target_uid,
    )

    create_service_account()
    track_created(f"sa/{sa_name}")

    try:
        create_role()
        logger.success(f"Created Role {role_name}")
        track_created(f"role/{role_name}")
    except Exception as e:
        logger.error(f"Failed to create Role: {e}")

    try:
        create_role_binding()
        logger.success(f"Created RoleBinding {binding_name}")
        track_created(f"rolebinding/{binding_name}")
    except Exception as e:
        logger.error(f"Failed to create RoleBinding: {e}")

    if patch_deployment():
        record_applied(operation_id, "patched")
        logger.success(f"Patched {service} to use SA {sa_name}")
        return True

    record_failed(operation_id, "patch failed")
    return False


def cleanup_legacy_mutation(exploit_type: str, service: str, namespace: str) -> None:
    """Close matching legacy journal operations after a successful revert."""
    cleanup_matching(exploit_type, service, namespace)


def mark_legacy_manual_recovery(operation: OperationRecord) -> None:
    """Mark the operation's run for manual recovery."""
    mark_manual_recovery(operation.run_id)
