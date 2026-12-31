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

import json
import time
from typing import Any

import jsonpatch
from kubernetes import client, config
from kubernetes.client import V1Deployment
from kubernetes.client.rest import ApiException
from kubernetes.stream import stream

from kimera.application.config.schemas import TimeoutConfig
from kimera.container.core.command import run_command
from kimera.container.core.exceptions import K8sError

from . import k8s_exec, k8s_resources
from .k8s_resources import _delete_options
from .logger import SecurityLogger, setup_logger


class K8sClient:
    """Wrapper for Kubernetes client operations."""

    find_pod_for_service = k8s_resources.find_pod_for_service
    _get_pods_by_labels = k8s_resources._get_pods_by_labels
    list_network_policies = k8s_resources.list_network_policies
    create_network_policy = k8s_resources.create_network_policy
    delete_network_policy = k8s_resources.delete_network_policy
    network_policy_exists = k8s_resources.network_policy_exists
    get_daemonset = k8s_resources.get_daemonset
    create_daemonset = k8s_resources.create_daemonset
    delete_daemonset = k8s_resources.delete_daemonset
    daemonset_exists = k8s_resources.daemonset_exists
    create_service_account = k8s_resources.create_service_account
    delete_service_account = k8s_resources.delete_service_account
    create_cluster_role = k8s_resources.create_cluster_role
    delete_cluster_role = k8s_resources.delete_cluster_role
    create_cluster_role_binding = k8s_resources.create_cluster_role_binding
    delete_cluster_role_binding = k8s_resources.delete_cluster_role_binding

    def __init__(
        self,
        namespace: str = "default",
        logger: SecurityLogger | None = None,
        verbose: bool = False,
        timeouts: TimeoutConfig | None = None,
        kubeconfig_path: str | None = None,
        context: str | None = None,
        force_in_cluster: bool = False,
    ) -> None:
        """Configure namespace, logger, timeouts, and credential selection."""
        if force_in_cluster and (kubeconfig_path is not None or context is not None):
            raise ValueError(
                "in-cluster and kubeconfig credential selection are mutually exclusive"
            )
        self.namespace = namespace
        self.logger = logger or SecurityLogger(setup_logger(__name__))
        self.verbose = verbose
        self.timeouts = timeouts or TimeoutConfig()
        self.kubeconfig_path = kubeconfig_path
        self.context = context
        self.force_in_cluster = force_in_cluster

        try:
            if force_in_cluster:
                config.load_incluster_config()
            elif kubeconfig_path is not None or context is not None:
                config.load_kube_config(config_file=kubeconfig_path, context=context)
            else:
                try:
                    config.load_incluster_config()
                except config.ConfigException:
                    config.load_kube_config()
        except config.ConfigException as e:
            raise K8sError("Cannot connect to Kubernetes cluster") from e

        self.v1: client.CoreV1Api = client.CoreV1Api()
        self.apps_v1: client.AppsV1Api = client.AppsV1Api()
        self.networking_v1: client.NetworkingV1Api = client.NetworkingV1Api()
        self.rbac_v1: client.RbacAuthorizationV1Api = client.RbacAuthorizationV1Api()
        self.batch_v1: client.BatchV1Api = client.BatchV1Api()
        self.admissionregistration_v1: client.AdmissionregistrationV1Api = (
            client.AdmissionregistrationV1Api()
        )
        self.apiextensions_v1: client.ApiextensionsV1Api = client.ApiextensionsV1Api()

    def get_deployment(self, name: str) -> V1Deployment | None:
        """Get a deployment by name."""
        try:
            return self.apps_v1.read_namespaced_deployment(name, self.namespace)
        except ApiException as e:
            if e.status == 404:
                return None
            raise K8sError(f"Failed to get deployment {name}: {e}") from e

    def exec_in_pod(self, pod_name: str, command: str, container: str | None = None) -> str:
        """Execute command in pod."""
        return k8s_exec.exec_in_pod(
            self,
            pod_name,
            command,
            container,
            stream_factory=stream,
        )

    def patch_deployment(
        self, name: str, patches: list[dict[str, Any]], dry_run: bool = False
    ) -> bool:
        """Apply JSON patch to deployment with verbose logging."""
        try:
            deployment = self.get_deployment(name)
            if not deployment:
                raise K8sError(f"Deployment {name} not found")

            deployment_dict = client.ApiClient().sanitize_for_serialization(deployment)

            if self.verbose:
                self.logger.info(f"Current deployment state for {name}:")
                self._log_deployment_security_context(deployment_dict)

            if self.verbose or dry_run:
                self.logger.info(f"Patches to be applied to {name}:")
                for patch in patches:
                    self.logger.info(f"  {json.dumps(patch, indent=2)}")

            try:
                patched = jsonpatch.apply_patch(deployment_dict, patches)
            except jsonpatch.JsonPatchException as e:
                self.logger.error(f"Patch validation failed: {e}")
                return False

            if self.verbose:
                self.logger.info(f"Patched deployment state for {name}:")
                self._log_deployment_security_context(patched)

            if not dry_run:
                self.apps_v1.patch_namespaced_deployment(
                    name=name, namespace=self.namespace, body=patched
                )
                self.logger.success(f"Patched {name}")
                self.wait_for_rollout(name)
            else:
                self.logger.info(f"DRY RUN: Would patch {name}")

            return True

        except ApiException as e:
            self.logger.error(f"Failed to patch {name}: {e}")
            return False

    def _log_deployment_security_context(self, deployment_dict: dict[str, Any]) -> None:
        """Log security-relevant parts of deployment."""
        try:
            spec = deployment_dict.get("spec", {}).get("template", {}).get("spec", {})

            self.logger.info("  Pod-level security:")
            self.logger.info(f"    hostPID: {spec.get('hostPID', False)}")
            self.logger.info(f"    hostNetwork: {spec.get('hostNetwork', False)}")
            self.logger.info(f"    hostIPC: {spec.get('hostIPC', False)}")

            containers = spec.get("containers", [])
            for i, container in enumerate(containers):
                self.logger.info(f"  Container {i} ({container.get('name', 'unnamed')}):")
                sec_ctx = container.get("securityContext", {})
                if sec_ctx:
                    self.logger.info(f"    privileged: {sec_ctx.get('privileged', False)}")
                    self.logger.info(f"    runAsNonRoot: {sec_ctx.get('runAsNonRoot', 'not set')}")
                    self.logger.info(f"    runAsUser: {sec_ctx.get('runAsUser', 'not set')}")
                    self.logger.info(
                        f"    allowPrivilegeEscalation: {sec_ctx.get('allowPrivilegeEscalation', 'not set')}"
                    )
                    caps = sec_ctx.get("capabilities", {})
                    if caps:
                        self.logger.info(f"    capabilities.add: {caps.get('add', [])}")
                        self.logger.info(f"    capabilities.drop: {caps.get('drop', [])}")
                else:
                    self.logger.info("    No security context defined")

                resources = container.get("resources", {})
                if resources:
                    limits = resources.get("limits", {})
                    requests = resources.get("requests", {})
                    self.logger.info(f"    resources.limits: {limits}")
                    self.logger.info(f"    resources.requests: {requests}")
                else:
                    self.logger.info("    No resource limits defined")
        except Exception as e:
            self.logger.error(f"Error logging deployment state: {e}")

    def wait_for_rollout(self, deployment_name: str, timeout: int | None = None) -> bool:
        """Wait for deployment rollout to complete, defaulting to the configured timeout."""
        if timeout is None:
            timeout = self.timeouts.rollout
        self.logger.info(f"Waiting for {deployment_name} rollout...")
        start_time = time.time()

        while time.time() - start_time < timeout:
            deployment = self.get_deployment(deployment_name)
            if not deployment:
                return False

            if deployment.status:
                updated = deployment.status.updated_replicas or 0
                ready = deployment.status.ready_replicas or 0
            else:
                updated = 0
                ready = 0

            replicas = deployment.spec.replicas or 0

            if updated == replicas and ready == replicas and replicas > 0:
                self.logger.success(f"{deployment_name} rollout complete")
                return True

            time.sleep(5)

        self.logger.warning(f"Timeout waiting for {deployment_name} rollout")
        return False

    def rollback_deployment(self, name: str, revision: int | None = None) -> bool:
        """Rollback deployment to previous or specific revision."""
        try:
            cmd = [
                "kubectl",
                "rollout",
                "undo",
                f"deployment/{name}",
                "-n",
                self.namespace,
            ]
            if revision:
                cmd.extend(["--to-revision", str(revision)])
            if self.kubeconfig_path is not None:
                cmd.extend(["--kubeconfig", self.kubeconfig_path])
            if self.context is not None:
                cmd.extend(["--context", self.context])
            result = run_command(cmd, logger=self.logger, timeout=self.timeouts.command)
            if result.success:
                self.logger.success(f"Rolled back {name} to revision {revision or 'previous'}.")
                return True
            self.logger.error(f"Failed to rollback {name}: {result.stderr}")
            return False
        except Exception as e:
            self.logger.error(f"Error during rollback: {e}")
            return False


__all__ = ["K8sClient", "_delete_options"]
