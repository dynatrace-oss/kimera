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

import click

from ..container.core.k8s_client import K8sClient
from ..core import policy
from ..domain.mutation import EffectAction, EffectSpec
from ..domain.object_ref import ObjectRef, ObjectScope
from . import _require_mutation, _resolve_services


@click.command()
@click.argument("service", required=False)
@click.option("--revision", "-r", type=int, help="Rollback to specific revision")
@click.pass_context
def rollback(ctx: click.Context, service: str | None, revision: int | None) -> None:
    """Rollback deployment to a previous revision."""
    config = ctx.obj["config"]
    k8s = ctx.obj["k8s"]

    if service:
        if not config.dry_run:
            _require_mutation(policy.MUTATE_DEPLOYMENT, config.namespace, 1)
        _rollback_deployment(ctx, k8s, service, revision)
    else:
        services = _resolve_services(config, k8s)
        if services and not config.dry_run:
            _require_mutation(policy.MUTATE_DEPLOYMENT, config.namespace, len(services))
        for svc in services:
            _rollback_deployment(ctx, k8s, svc, revision)


@click.command()
@click.pass_context
def rollback_original(ctx: click.Context) -> None:
    """Rollback all services to original version (revision 1)."""
    config = ctx.obj["config"]
    logger = ctx.obj["logger"]
    k8s = ctx.obj["k8s"]

    logger.info("Rolling back all services to original versions...")
    services = _resolve_services(config, k8s)
    if services and not config.dry_run:
        _require_mutation(policy.MUTATE_DEPLOYMENT, config.namespace, len(services))
    for service in services:
        _rollback_deployment(ctx, k8s, service, revision=1)


def _rollback_deployment(
    ctx: click.Context,
    k8s: K8sClient,
    service: str,
    revision: int | None,
) -> None:
    """Use the guarded writer for rollback when revision semantics are representable."""
    config = ctx.obj["config"]
    if config.dry_run:
        ctx.obj["logger"].info(f"DRY RUN: Would rollback {service}")
        return
    writer = ctx.obj.get("mutation_writer") if ctx.obj.get("environment_guarded") else None
    if writer is None:
        k8s.rollback_deployment(service, revision)
        return
    if revision is not None:
        raise click.ClickException(
            "guarded rollback to an explicit revision requires a revision-aware typed writer"
        )
    uid, resource_version = _deployment_identity(k8s, service)
    effect = EffectSpec(
        action=EffectAction.ROLLBACK_DEPLOYMENT,
        target=ObjectRef(
            api_version="apps/v1",
            kind="Deployment",
            name=service,
            namespace=k8s.namespace,
            scope=ObjectScope.NAMESPACED,
            uid=uid,
            resource_version=resource_version,
        ),
    )
    operation = writer.begin_operation(policy.MUTATE_DEPLOYMENT, (effect,))
    try:
        operation.rollback_deployment(effect)
        operation.complete()
    except Exception:
        operation.abort("deployment-rollback-failed")
        raise


def _deployment_identity(k8s: K8sClient, service: str) -> tuple[str | None, str | None]:
    """Read the rollback target's current object identity."""
    deployment = k8s.get_deployment(service)
    metadata = deployment.metadata if deployment is not None else None
    uid = getattr(metadata, "uid", None)
    resource_version = getattr(metadata, "resource_version", None)
    return (
        uid if isinstance(uid, str) else None,
        resource_version if isinstance(resource_version, str) else None,
    )
