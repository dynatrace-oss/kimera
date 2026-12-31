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

from collections.abc import Callable

import click

from ..container.assessment.scanner import SecurityScanner
from ..container.core.journal import (
    cleanup_matching,
    pending_operations,
    reconcile,
    record_applied,
    record_failed,
    record_intent,
)
from ..container.core.k8s_client import K8sClient
from ..container.core.k8s_meta import meta_name
from ..container.core.logger import SecurityLogger, console
from ..container.resource_applier import ResourceApplier
from ..core import policy
from ..domain.journal import OperationRecord
from . import EXPLOIT_FAMILY, EXPLOITS, REGISTRY, _require_mutation, _resolve_services
from .environment import execute_guarded_recovery, exploit_kwargs
from .recovery import emit_recovery_result
from .rollback import rollback as rollback
from .rollback import rollback_original as rollback_original


@click.command()
@click.argument("exploit_type", required=False)
@click.pass_context
def revert(ctx: click.Context, exploit_type: str | None) -> None:
    """Revert changes made by kimera, restoring original deployment state."""
    config = ctx.obj["config"]
    logger = ctx.obj["logger"]
    k8s = ctx.obj["k8s"]

    recovery_runtime = ctx.obj.get("recovery_runtime")
    if recovery_runtime is not None:
        if exploit_type:
            raise click.ClickException("guarded recovery is run-scoped and rejects exploit types")
        emit_recovery_result(ctx, execute_guarded_recovery(recovery_runtime))
        return

    if exploit_type:
        if exploit_type not in EXPLOITS:
            logger.error(f"Unknown exploit type: {exploit_type}")
            return

        service = config.exploit_mappings.get(exploit_type)
        if not service:
            logger.error(f"No service mapping found for {exploit_type}")
            return

        family = EXPLOIT_FAMILY.get(exploit_type)
        if family is not None and not config.dry_run:
            _require_mutation(family, config.namespace, 1)

        exploit_class = EXPLOITS[exploit_type]
        exploit_instance = exploit_class(
            k8s,
            service,
            logger,
            **exploit_kwargs(ctx, exploit_type),
        )
        exploit_instance.revert(dry_run=config.dry_run)
        return

    ops = pending_operations(namespace=config.namespace)
    if not ops:
        logger.info("No recorded operations to revert")
        return

    logger.info(f"Reverting {len(ops)} recorded operation(s)...")

    if not config.dry_run:
        reconcile(_observer(k8s, logger))

    counts: dict[str, int] = {}
    for op in ops:
        family = (
            policy.MUTATE_NETWORK_POLICY
            if op.action == "apply"
            else EXPLOIT_FAMILY.get(op.exploit_type)
        )
        if family is not None:
            counts[family] = counts.get(family, 0) + 1
    if not config.dry_run:
        for family, count in counts.items():
            _require_mutation(family, config.namespace, count)

    seen: set[tuple[str, str]] = set()
    for op in ops:
        key = (op.exploit_type, op.service)
        if key in seen:
            continue
        seen.add(key)

        if op.action == "apply":
            _revert_applied_resources(k8s, logger, config.namespace, config.dry_run)
            if not config.dry_run:
                cleanup_matching(op.exploit_type, op.service, config.namespace)
        elif op.exploit_type in REGISTRY:
            entry = REGISTRY[op.exploit_type]
            exploit_instance = entry.cls(
                k8s,
                op.service,
                logger,
                **exploit_kwargs(ctx, op.exploit_type),
            )
            exploit_instance.revert(dry_run=config.dry_run)
        else:
            logger.warning(f"Unknown exploit type in journal: {op.exploit_type}")

    if not config.dry_run:
        logger.success("All operations reverted")


@click.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show current deployment and security status."""
    config = ctx.obj["config"]
    logger = ctx.obj["logger"]
    k8s = ctx.obj["k8s"]

    logger.info("Checking current status...")

    console.print("\n[bold]Namespace Status[/bold]")
    try:
        ns = k8s.v1.read_namespace(config.namespace)
        console.print(f"✅ Namespace '{ns}' exists")
    except Exception:
        console.print("❌ Namespace not found")
        return

    console.print("\n[bold]Deployment Status[/bold]")
    deployments = k8s.apps_v1.list_namespaced_deployment(config.namespace)

    for dep in deployments.items:
        ready = f"{dep.status.ready_replicas or 0}/{dep.spec.replicas}"
        if dep.status.ready_replicas == dep.spec.replicas:
            console.print(f"✅ {dep.metadata.name}: {ready}")
        else:
            console.print(f"⚠️  {dep.metadata.name}: {ready}")

    console.print("\n[bold]Security Status[/bold]")
    scanner = SecurityScanner(k8s, logger)
    services = _resolve_services(config, k8s)
    scanner.quick_security_check(services)


@click.command("apply")
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@click.pass_context
def apply_resources(ctx: click.Context, file: str) -> None:
    """Apply Kubernetes resources from a YAML file."""
    config = ctx.obj["config"]
    logger = ctx.obj["logger"]
    k8s = ctx.obj["k8s"]

    applier = ResourceApplier(
        k8s,
        logger,
        mutation_writer=ctx.obj.get("mutation_writer")
        if ctx.obj.get("environment_guarded")
        else None,
        run_id=ctx.obj.get("run_id"),
    )
    if not config.dry_run:
        _require_mutation(policy.MUTATE_NETWORK_POLICY, config.namespace, 1)
    operation_id = (
        record_intent("apply", "applied-resources", str(file), config.namespace)
        if not config.dry_run and not ctx.obj.get("environment_guarded")
        else None
    )
    applied, _ = applier.apply_from_file(file, config.namespace, dry_run=config.dry_run)

    if operation_id is not None:
        if applied > 0:
            record_applied(operation_id, "applied")
        else:
            record_failed(operation_id, "no resources applied")


def _revert_applied_resources(
    k8s: K8sClient,
    logger: SecurityLogger,
    namespace: str,
    dry_run: bool,
) -> None:
    from ..container.resource_applier import TOOLKIT_LABEL, TOOLKIT_LABEL_VALUE

    policies = k8s.list_network_policies(namespace)
    removed = 0
    for netpol in policies:
        labels = (netpol.metadata.labels if netpol.metadata else None) or {}
        if labels.get(TOOLKIT_LABEL) == TOOLKIT_LABEL_VALUE:
            name = meta_name(netpol.metadata)
            if dry_run:
                logger.info(f"DRY RUN: Would delete NetworkPolicy {name}")
            else:
                k8s.delete_network_policy(name, namespace)
            removed += 1

    if removed == 0:
        logger.info("No toolkit-managed resources found to remove")
    elif not dry_run:
        logger.success(f"Removed {removed} toolkit-managed resources")


def _observer(k8s: K8sClient, logger: SecurityLogger) -> Callable[[OperationRecord], bool]:
    """Observe whether a recorded operation's change is present in the cluster."""
    from ..container.resource_applier import TOOLKIT_LABEL, TOOLKIT_LABEL_VALUE

    def present(operation: OperationRecord) -> bool:
        if operation.action == "apply":
            policies = k8s.list_network_policies(operation.namespace)
            return any(
                ((policy.metadata.labels if policy.metadata else None) or {}).get(TOOLKIT_LABEL)
                == TOOLKIT_LABEL_VALUE
                for policy in policies
            )
        entry = REGISTRY.get(operation.exploit_type)
        if entry is None:
            return False
        return bool(entry.cls(k8s, operation.service).check_vulnerability())

    def present_or_assumed(operation: OperationRecord) -> bool:
        # An unreadable cluster state counts as applied so revert still attempts the rollback.
        try:
            return present(operation)
        except Exception:
            logger.warning(f"Could not observe {operation.exploit_type}; assuming it was applied")
            return True

    return present_or_assumed
