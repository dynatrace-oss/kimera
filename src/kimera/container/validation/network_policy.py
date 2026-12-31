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

from uuid import UUID

from kimera.domain.mutation import MutationWriter
from kimera.domain.object_ref import ObjectRef

from ...application.config.schemas import NetworkTopologyEntry
from ..core.k8s_client import K8sClient
from ..core.k8s_meta import meta_name
from ..core.logger import SecurityLogger
from .models import (
    ControlType,
    ValidationReport,
    ValidationResult,
    ValidationVerdict,
)
from .netpol_checks import (
    _check_default_deny,
    _check_policy_reachability,
    _discover_namespace_services,
)
from .netpol_probe import (
    PROBE_POD_NAME,
    _cleanup_probe_pod,
    _deploy_probe_pod,
    _test_connectivity,
    cleanup_probe_pod,
    deploy_probe_pod,
)
from .netpol_targets import (
    CROSS_NAMESPACE_TARGETS,
    INFRASTRUCTURE_TARGETS,
    METADATA_TARGETS,
    _verdict_for,
)

# Each table is probed identically; only the control name it reports under differs.
_TARGET_SUITES = (
    (METADATA_TARGETS, "cloud-metadata-block"),
    (INFRASTRUCTURE_TARGETS, "infrastructure-isolation"),
    (CROSS_NAMESPACE_TARGETS, "cross-namespace-isolation"),
)

# Probing every service would make validation scale with namespace size.
_MAX_INTRA_NAMESPACE_TARGETS = 5


def _cleanup_guarded_probe(
    pod_ref: ObjectRef | None,
    mutation_writer: MutationWriter,
    sec_logger: SecurityLogger,
    *,
    cleanup_of: UUID | None,
) -> None:
    if pod_ref is None:
        return
    if cleanup_of is None:
        sec_logger.warning("Could not clean up probe pod: creation operation id unavailable")
        return
    failure = cleanup_probe_pod(pod_ref, mutation_writer, cleanup_of=cleanup_of)
    if failure is not None:
        sec_logger.warning(f"Could not clean up probe pod: {failure}")


def validate_network_policies(
    k8s: K8sClient,
    sec_logger: SecurityLogger,
    network_topology: dict[str, NetworkTopologyEntry] | None = None,
    *,
    mutation_writer: MutationWriter | None = None,
    run_id: str | None = None,
) -> ValidationReport:
    """Validate that NetworkPolicies actually block unauthorized traffic.

    Deploys an ephemeral probe pod, tests connectivity against infrastructure,
    cross-namespace services and metadata endpoints, then compares it to policy.

    Args:
        k8s: Kubernetes client.
        sec_logger: Security logger for console output.
        network_topology: Profile topology, so declared external egress is checked
            alongside the pod-to-pod flows.
        mutation_writer: Guarded write surface for probe creation and cleanup.
        run_id: Owning run identifier required with ``mutation_writer``.

    Returns:
        ValidationReport with results for each connectivity test.
    """
    namespace = k8s.namespace
    report = ValidationReport(namespace=namespace, control_type=ControlType.NETWORK_POLICY)

    # Check default-deny first (no probe needed)
    default_deny_result = _check_default_deny(k8s, namespace)
    if default_deny_result:
        report.results.append(default_deny_result)

    reachability_results = _check_policy_reachability(k8s, namespace, network_topology)
    report.results.extend(reachability_results)
    broken = [r for r in reachability_results if r.verdict == ValidationVerdict.ERROR]
    if broken:
        sec_logger.warning(
            f"{len(broken)} declared flow(s) are severed: ingress permits them but "
            "the source's egress does not"
        )

    # Count existing policies
    try:
        policies = k8s.list_network_policies(namespace)
        sec_logger.info(f"Found {len(policies)} NetworkPolicies in {namespace}")
        for p in policies:
            sec_logger.info(f"  • {meta_name(p.metadata)}")
    except Exception:
        policies = []

    # Deploy probe pod
    sec_logger.info("Deploying network probe pod...")
    probe_ref: ObjectRef | None = None
    probe_operation_id: UUID | None = None
    probe_pod_name = PROBE_POD_NAME
    if mutation_writer is None:
        probe_failure = _deploy_probe_pod(k8s, namespace)
    elif run_id is None:
        probe_failure = "guarded probe validation requires a run id"
    else:
        probe_ref, probe_operation_id, probe_failure = deploy_probe_pod(
            k8s,
            namespace,
            mutation_writer=mutation_writer,
            run_id=run_id,
        )
        if probe_ref is not None and probe_ref.name is not None:
            probe_pod_name = probe_ref.name

    if probe_failure is not None:
        if mutation_writer is not None:
            _cleanup_guarded_probe(
                probe_ref,
                mutation_writer,
                sec_logger,
                cleanup_of=probe_operation_id,
            )
        sec_logger.warning(
            f"Could not deploy probe pod ({probe_failure}). "
            "Active connectivity tests were NOT executed — no control below was verified."
        )
        # Recorded as ERROR, not omitted: a ratio computed over only the static checks
        # reads as a pass for controls nothing measured.
        report.results.append(
            ValidationResult(
                control_type=ControlType.NETWORK_POLICY,
                control_name="active-connectivity-tests",
                test_description=(
                    "Probe pod reaches blocked targets (metadata, API server, cross-namespace, "
                    "intra-namespace) to prove the policies hold"
                ),
                expected="EXECUTED",
                actual="NOT_EXECUTED",
                verdict=ValidationVerdict.ERROR,
                evidence=f"probe pod could not be run: {probe_failure}",
                remediation_hint=(
                    "Grant the probe pod the security context the namespace's Pod Security "
                    "Admission level requires, or run validation from a namespace that permits "
                    "it. Until it runs, these controls are unverified, not passing."
                ),
            )
        )
        report.summary = (
            f"NetworkPolicy validation: {report.passed}/{report.total} static checks passed; "
            f"active connectivity tests NOT executed ({probe_failure})."
        )
        return report

    def probe_connectivity(host: str, port: int) -> str:
        if mutation_writer is None:
            return _test_connectivity(k8s, namespace, host, port)
        return _test_connectivity(k8s, namespace, host, port, pod_name=probe_pod_name)

    try:
        for targets, control_name in _TARGET_SUITES:
            for target in targets:
                sec_logger.info(f"Testing: {target['label']}...")
                state = probe_connectivity(target["host"], target["port"])
                actual, verdict, evidence = _verdict_for(state, target["host"], target["port"])
                if target["should_block"]:
                    report.results.append(
                        ValidationResult(
                            control_type=ControlType.NETWORK_POLICY,
                            control_name=control_name,
                            test_description=f"{target['label']} should be blocked",
                            expected="BLOCK",
                            actual=actual,
                            verdict=verdict,
                            evidence=evidence,
                            remediation_hint=target.get("remediation", ""),
                        )
                    )

        # Services that should be unreachable from a pod with no matching labels.
        # The probe pod carries kimera labels, so most policies should not admit it.
        namespace_services = _discover_namespace_services(k8s, namespace)
        if namespace_services and policies:
            sec_logger.info("Testing intra-namespace isolation...")
            for svc in namespace_services[:_MAX_INTRA_NAMESPACE_TARGETS]:
                svc_name = svc["name"]
                svc_port = svc["port"]
                state = probe_connectivity(svc_name, svc_port)
                actual, verdict, evidence = _verdict_for(state, svc_name, svc_port)

                report.results.append(
                    ValidationResult(
                        control_type=ControlType.NETWORK_POLICY,
                        control_name="intra-namespace-isolation",
                        test_description=(
                            f"Unlabeled probe pod should not reach {svc_name}:{svc_port}"
                        ),
                        expected="BLOCK",
                        actual=actual,
                        verdict=verdict,
                        evidence=evidence,
                        remediation_hint=(
                            f"Ensure NetworkPolicy for {svc_name} uses specific podSelector "
                            "labels in ingress rules, not an empty selector."
                        )
                        if state == "OPEN"
                        else "",
                    )
                )

    finally:
        sec_logger.info("Cleaning up probe pod...")
        if mutation_writer is None:
            _cleanup_probe_pod(k8s, namespace)
        else:
            _cleanup_guarded_probe(
                probe_ref,
                mutation_writer,
                sec_logger,
                cleanup_of=probe_operation_id,
            )

    passed = report.passed
    failed = report.failed
    total = report.total
    report.summary = (
        f"NetworkPolicy validation: {passed}/{total} passed, {failed} failed. "
        f"Policies in namespace: {len(policies)}."
    )

    return report
