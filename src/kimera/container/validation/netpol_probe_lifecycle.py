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

"""Run-owned NetworkPolicy probe lifecycle."""

import time
from uuid import UUID

from kubernetes.client import ApiException

from kimera.domain.mutation import EffectAction, EffectSpec, MutationWriteError, MutationWriter
from kimera.domain.object_ref import ObjectRef

from ..core.k8s_client import K8sClient
from ..mutation.write_handlers import object_ref_from_manifest
from .netpol_probe_manifest import build_probe_pod_manifest


def deploy_probe_pod(
    k8s: K8sClient,
    namespace: str,
    *,
    mutation_writer: MutationWriter,
    run_id: str,
) -> tuple[ObjectRef | None, UUID | None, str | None]:
    """Create a run-owned probe through the writer and wait for it."""
    manifest = build_probe_pod_manifest(namespace, run_id=run_id)
    target = object_ref_from_manifest(manifest)
    effect = EffectSpec(
        action=EffectAction.CREATE_OWNED_OBJECT,
        target=target,
        body=manifest,
    )

    created, operation_id, failure = _create_written_probe_pod(mutation_writer, effect)
    if failure is not None:
        return created, operation_id, failure
    wait_failure = _wait_for_probe(k8s, namespace, str(target.name))
    return created, operation_id, wait_failure


def cleanup_probe_pod(
    pod_ref: ObjectRef,
    mutation_writer: MutationWriter,
    *,
    cleanup_of: UUID,
) -> str | None:
    """Delete a run-owned probe through a recovery-class typed write."""
    effect = EffectSpec(
        action=EffectAction.DELETE_OWNED_OBJECT,
        target=pod_ref,
        cleanup_of=cleanup_of,
    )
    try:
        operation = mutation_writer.begin_operation("run_probe_pod", [effect], recovery=True)
        try:
            operation.delete_owned_object(effect)
        except Exception:
            operation.abort("probe-cleanup-failed")
            raise
        operation.complete()
    except MutationWriteError as error:
        return str(error)
    return None


def _create_written_probe_pod(
    mutation_writer: MutationWriter,
    effect: EffectSpec,
) -> tuple[ObjectRef | None, UUID | None, str | None]:
    try:
        operation = mutation_writer.begin_operation("run_probe_pod", [effect])
        try:
            created = operation.create_owned_object(effect)
            operation_id = operation.operation_id_for(effect)
        except Exception:
            operation.abort("probe-create-failed")
            raise
        operation.complete()
    except MutationWriteError as error:
        return None, None, str(error)
    return created, operation_id, None


def _wait_for_probe(k8s: K8sClient, namespace: str, pod_name: str) -> str | None:
    for _ in range(30):
        try:
            pod = k8s.v1.read_namespaced_pod(pod_name, namespace)
            if pod.status and pod.status.phase == "Running":
                return None
        except ApiException:
            pass
        time.sleep(2)
    return "probe pod never reached Running within 60s"
