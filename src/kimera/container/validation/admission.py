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

"""Validate that admission controllers actually reject policy-violating resources.

Uses ``--dry-run=server`` so test resources pass through all admission webhooks
but are never persisted. Safe for production.
"""

import logging
from collections.abc import Callable
from typing import cast

from kubernetes.client import ApiException, V1Pod

from ..core.k8s_client import K8sClient
from ..core.logger import SecurityLogger
from .admission_cases import ADMISSION_TEST_CASES, _build_test_pod
from .admission_detection import _detect_admission_controllers
from .models import (
    ControlType,
    ValidationReport,
    ValidationResult,
    ValidationVerdict,
)

logger = logging.getLogger(__name__)


def validate_admission(
    k8s: K8sClient,
    sec_logger: SecurityLogger,
    *,
    server_dry_run_authorizer: Callable[[], object] | None = None,
) -> ValidationReport:
    """Validate that admission controllers reject policy-violating resources.

    For each test case, submits a pod spec via ``dry_run=["All"]`` (server-side
    dry-run). The resource passes through all admission webhooks but is never
    persisted. If the API server accepts the resource, the admission controller
    failed to enforce its policy.

    Args:
        k8s: Kubernetes client.
        sec_logger: Security logger for console output.
        server_dry_run_authorizer: Guarded-mode authorization hook invoked before
            every server-side dry-run request. Unguarded callers omit it.

    Returns:
        ValidationReport with results for each admission test.
    """
    namespace = k8s.namespace
    report = ValidationReport(namespace=namespace, control_type=ControlType.ADMISSION)

    # Detect what's installed
    controllers = _detect_admission_controllers(k8s)
    if controllers:
        sec_logger.info(
            f"Detected admission controllers: "
            f"{', '.join(c['type'] + '(' + c['name'] + ')' for c in controllers)}"
        )
    else:
        sec_logger.warning(
            "No admission controllers detected (no PSA labels, Kyverno, or Gatekeeper). "
            "All test resources will likely be admitted."
        )

    for test_case in ADMISSION_TEST_CASES:
        test_id = test_case["id"]
        description = test_case["description"]
        expected_rejection = test_case.get("expected_rejection", True)

        sec_logger.info(f"Testing: {description}...")

        pod_body = _build_test_pod(namespace, test_case)

        if server_dry_run_authorizer is not None:
            server_dry_run_authorizer()

        try:
            # Server-side dry-run: passes through admission webhooks, never persisted
            k8s.v1.create_namespaced_pod(
                namespace=namespace,
                body=cast(V1Pod, pod_body),
                dry_run="All",
            )
            # If we get here, the pod was admitted (no rejection)
            if expected_rejection:
                report.results.append(
                    ValidationResult(
                        control_type=ControlType.ADMISSION,
                        control_name=test_id,
                        test_description=description,
                        expected="REJECT",
                        actual="ADMITTED",
                        verdict=ValidationVerdict.FAIL,
                        evidence="Pod was admitted by API server (dry-run=server)",
                        remediation_hint=test_case.get("remediation", ""),
                    )
                )
            else:
                report.results.append(
                    ValidationResult(
                        control_type=ControlType.ADMISSION,
                        control_name=test_id,
                        test_description=description,
                        expected="ADMIT",
                        actual="ADMITTED",
                        verdict=ValidationVerdict.PASS,
                    )
                )

        except ApiException as e:
            # Rejection by admission controller (403 or 422 typically)
            if e.status in (403, 422):
                reason = str(e.reason or "")
                body_str = str(e.body or "")[:500]

                if expected_rejection:
                    report.results.append(
                        ValidationResult(
                            control_type=ControlType.ADMISSION,
                            control_name=test_id,
                            test_description=description,
                            expected="REJECT",
                            actual="REJECTED",
                            verdict=ValidationVerdict.PASS,
                            evidence=f"HTTP {e.status}: {reason}. {body_str}",
                        )
                    )
                else:
                    report.results.append(
                        ValidationResult(
                            control_type=ControlType.ADMISSION,
                            control_name=test_id,
                            test_description=description,
                            expected="ADMIT",
                            actual="REJECTED",
                            verdict=ValidationVerdict.FAIL,
                            evidence=f"HTTP {e.status}: {reason}. {body_str}",
                        )
                    )
            else:
                report.results.append(
                    ValidationResult(
                        control_type=ControlType.ADMISSION,
                        control_name=test_id,
                        test_description=description,
                        expected="REJECT" if expected_rejection else "ADMIT",
                        actual=f"ERROR (HTTP {e.status})",
                        verdict=ValidationVerdict.ERROR,
                        evidence=str(e)[:500],
                    )
                )

        except Exception as e:
            report.results.append(
                ValidationResult(
                    control_type=ControlType.ADMISSION,
                    control_name=test_id,
                    test_description=description,
                    expected="REJECT" if expected_rejection else "ADMIT",
                    actual=f"ERROR: {type(e).__name__}",
                    verdict=ValidationVerdict.ERROR,
                    evidence=str(e)[:500],
                )
            )

    passed = report.passed
    failed = report.failed
    total = report.total
    report.summary = (
        f"Admission validation: {passed}/{total} passed, {failed} failed. "
        f"Controllers: {', '.join(c['type'] for c in controllers) or 'none detected'}."
    )

    return report
