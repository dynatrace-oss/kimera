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

from pathlib import Path

import click

from ..application.config.registry import ExploitRegistry
from ..container.core.exceptions import (
    PermissionDeniedError,
    ProviderError,
    ProviderNotConfiguredError,
)
from ..container.core.journal import record_applied, record_failed, record_intent
from ..container.core.logger import console
from ..container.remediations.exploit_findings import FindingsDocument
from ..container.remediations.exploit_findings import load as load_findings
from ..container.remediations.finding_scope import NAMESPACE_SCOPE, TARGETED_SCOPE
from ..container.resource_applier import ResourceApplier
from ..core import policy
from ..core.enrichment import EnrichmentProvider
from ..core.llm import DEFAULT_MODEL
from . import REGISTRY as _REGISTRY
from . import _require_mutation
from .prompts import confirm

REGISTRY: ExploitRegistry = _REGISTRY


@click.command("generate")
@click.option(
    "--mode",
    default="remediate",
    show_default=True,
    type=click.Choice(["remediate", "exploit"]),
    help="Generation mode.",
)
@click.option(
    "--type",
    "exploit_type",
    default="missing-network-policies",
    show_default=True,
    type=click.Choice(["all"] + REGISTRY.types),
    help="Type of remediation or exploit to generate.",
)
@click.option("--service", default=None, help="Target service for exploit mode.")
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--model",
    default=DEFAULT_MODEL,
    show_default=True,
    help="Model identifier. A 'provider/model' prefix routes through litellm.",
)
@click.option(
    "--apply", "apply_generated", is_flag=True, default=False, help="Apply after generation."
)
@click.option(
    "--enrich",
    default=None,
    type=click.Choice(["dynatrace"]),
    help="Enrich LLM context with observability data.",
)
@click.option(
    "--enrich-strategy",
    default="targeted",
    show_default=True,
    type=click.Choice(["targeted", "llm-query", "davis"]),
    help="Enrichment data fetching strategy.",
)
@click.option(
    "--from-findings",
    "findings_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Findings document from 'kimera exploit --json'.",
)
@click.option(
    "--scope",
    default=None,
    type=click.Choice([TARGETED_SCOPE, NAMESPACE_SCOPE]),
    help="Remediation scope. Defaults to targeted with findings, namespace without.",
)
@click.option("--yes", "-y", is_flag=True, default=False, help="Skip confirmation prompt.")
@click.pass_context
def generate(
    ctx: click.Context,
    mode: str,
    exploit_type: str,
    service: str | None,
    output: str | None,
    model: str,
    apply_generated: bool,
    enrich: str | None,
    enrich_strategy: str,
    findings_path: Path | None,
    scope: str | None,
    yes: bool,
) -> None:
    """Generate security remediations or exploit patches using an LLM."""
    config = ctx.obj["config"]
    logger = ctx.obj["logger"]
    k8s = ctx.obj["k8s"]

    from ..container.remediations.generator import LLMRemediationGenerator

    try:
        findings, scope = _resolve_scope(findings_path, scope)
    except ValueError as e:
        raise click.ClickException(str(e)) from e

    if output is None:
        output = "kimera-exploit.yaml" if mode == "exploit" else "kimera-remediations.yaml"

    # Fetch enrichment context from observability platform
    compliance_context: str | None = None
    topology_context: str | None = None

    if enrich:
        provider = _create_enrichment_provider(enrich, strategy=enrich_strategy, model=model)
        if provider:
            enrichment = provider.fetch(
                logger=logger,
                namespace=config.namespace,
                cluster_name=config.kubernetes.context or "",
                exploit_type=exploit_type,
            )
            if enrichment:
                compliance_context = enrichment.compliance_context
                topology_context = enrichment.topology_context

    generator = LLMRemediationGenerator(
        k8s=k8s,
        logger=logger,
        network_topology=config.network_topology,
        model=model,
    )

    try:
        if mode == "exploit":
            yaml_output = generator.generate_exploit(
                exploit_type=exploit_type,
                service=service,
                kspm_context=compliance_context,
                smartscape_context=topology_context,
            )
        else:
            logger.info(f"Remediation scope: {scope}")
            yaml_output = generator.generate(
                exploit_type=exploit_type,
                kspm_context=compliance_context,
                smartscape_context=topology_context,
                findings=findings,
                scope=scope,
            )
    except (ImportError, ProviderNotConfiguredError) as e:
        raise click.ClickException(str(e)) from e
    except (PermissionDeniedError, ProviderError, ValueError) as e:
        raise click.ClickException(f"Generation failed: {e}") from e

    from pathlib import Path

    Path(output).write_text(yaml_output)
    label = "exploit patches" if mode == "exploit" else "remediations"
    logger.success(f"Generated {label} written to {output}")
    console.print(f"\n[dim]Preview:[/dim]\n{yaml_output[:2000]}")
    if len(yaml_output) > 2000:
        console.print(f"[dim]... ({len(yaml_output)} chars total, see {output})[/dim]")

    if not apply_generated:
        console.print(f"\n[dim]Re-run with --apply to apply, or use: kimera apply {output}[/dim]")
        return

    if not yes and not config.dry_run:
        if not confirm(ctx, f"\nApply {label} from {output}?", default=False):
            logger.info("Cancelled")
            return

    applier = ResourceApplier(
        k8s,
        logger,
        mutation_writer=ctx.obj.get("mutation_writer")
        if ctx.obj.get("environment_guarded")
        else None,
        run_id=ctx.obj.get("run_id"),
    )

    family = policy.MUTATE_DEPLOYMENT if mode == "exploit" else policy.MUTATE_NETWORK_POLICY
    if not config.dry_run:
        _require_mutation(family, config.namespace, 1)

    op_action = "make_vulnerable" if mode == "exploit" else "apply"
    operation_id = (
        record_intent(op_action, exploit_type, output, config.namespace)
        if not config.dry_run and not ctx.obj.get("environment_guarded")
        else None
    )

    if mode == "exploit":
        applied, _ = applier.apply_exploit_patches(output, config.namespace, dry_run=config.dry_run)
    else:
        applied, _ = applier.apply_from_file(output, config.namespace, dry_run=config.dry_run)

    if operation_id is not None:
        if applied > 0:
            record_applied(operation_id, "applied")
        else:
            record_failed(operation_id, "no resources applied")


def _resolve_scope(
    findings_path: Path | None, scope: str | None
) -> tuple[FindingsDocument | None, str]:
    """Apply the scope defaulting rules and load the findings, if any.

    Raises:
        ValueError: if targeted scope is requested without findings, or the
            findings file is unreadable.
    """
    if scope is None:
        scope = TARGETED_SCOPE if findings_path else NAMESPACE_SCOPE
    if scope == TARGETED_SCOPE and findings_path is None:
        raise ValueError("--scope targeted requires --from-findings")
    return (load_findings(findings_path) if findings_path else None), scope


def _create_enrichment_provider(
    name: str,
    *,
    strategy: str = "targeted",
    model: str = "",
) -> EnrichmentProvider | None:
    """Create an enrichment provider by name.

    Returns None if the provider's dependencies are not installed.
    """
    if name == "dynatrace":
        from ..container.integrations.dynatrace.enrichment import DynatraceEnrichmentProvider

        kwargs: dict[str, str] = {}
        if model:
            kwargs["model"] = model
        return DynatraceEnrichmentProvider(strategy_name=strategy, **kwargs)
    return None
