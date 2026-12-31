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


import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from kimera.container.environment.lock_store import environment_lock_name
from kimera.container.environment.run_journal import environment_state_dir

from .entities_stub import DT_AUTH_ENV, DT_AUTH_VALUE, EntitiesStub
from .process import executable, run_argv


class HarnessEnvironment:
    """Runtime-generated kind harness environment and production CLI driver."""

    def __init__(
        self,
        *,
        repo_root: Path,
        runtime_dir: Path,
        kubeconfig: Path,
        context: str,
        namespace: str,
        external_namespace: str,
        cluster_uid: str,
        namespace_uid: str,
        caller_username: str,
        sentinel_ip: str,
        profile_path: Path,
        approval_path: Path,
        approval_artifact: str,
        state_dir: Path,
        ca_file: Path,
        entities_stub: EntitiesStub,
    ) -> None:
        self.repo_root = repo_root
        self.runtime_dir = runtime_dir
        self.kubeconfig = kubeconfig
        self.context = context
        self.namespace = namespace
        self.external_namespace = external_namespace
        self.cluster_uid = cluster_uid
        self.namespace_uid = namespace_uid
        self.caller_username = caller_username
        self.sentinel_ip = sentinel_ip
        self.profile_path = profile_path
        self.approval_path = approval_path
        self.approval_artifact = approval_artifact
        self.state_dir = state_dir
        self.ca_file = ca_file
        self.entities_stub = entities_stub
        self.target_name = "kind-harness-target"
        self.kubectl = executable("kubectl")
        self.uv = executable("uv")

    @property
    def profile_digest(self) -> str:
        """Digest the exact profile bytes as production admission does."""
        return hashlib.sha256(self.profile_path.read_bytes()).hexdigest()

    @property
    def lock_name(self) -> str:
        """Return the deterministic production lock object name."""
        return environment_lock_name(self.cluster_uid, self.namespace_uid)

    @property
    def environment_state_path(self) -> Path:
        """Return the environment-scoped local state directory."""
        return environment_state_dir(self.state_dir, self.cluster_uid, self.namespace_uid)

    def kubectl_json(self, args: list[str], *, timeout: float = 30) -> dict[str, Any]:
        """Run kubectl and decode its JSON output."""
        result = run_argv(
            [self.kubectl, "--kubeconfig", str(self.kubeconfig), *args, "-o", "json"],
            timeout=timeout,
        )
        decoded = json.loads(result.stdout)
        if not isinstance(decoded, dict):
            raise AssertionError("kubectl JSON output is not an object")
        return decoded

    def kubectl_object_or_none(self, args: list[str]) -> dict[str, Any] | None:
        """Read one object, returning None only for an API NotFound."""
        result = run_argv(
            [self.kubectl, "--kubeconfig", str(self.kubeconfig), *args, "-o", "json"],
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            if "NotFound" in result.stderr or "not found" in result.stderr:
                return None
            raise AssertionError(
                "kubectl read failed: "
                + " ".join(args)
                + f"\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        decoded = json.loads(result.stdout)
        return decoded if isinstance(decoded, dict) else None

    def lock_object(self) -> dict[str, Any] | None:
        """Read the production lock ConfigMap."""
        return self.kubectl_object_or_none(
            ["get", "configmap", self.lock_name, "-n", self.namespace]
        )

    def target_deployment(self) -> dict[str, Any]:
        """Read the harness target Deployment."""
        return self.kubectl_json(
            ["get", "deployment", self.target_name, "-n", self.namespace],
        )

    def journal(self) -> dict[str, Any]:
        """Decode the durable operation journal."""
        path = self.environment_state_path / "journal.json"
        decoded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(decoded, dict):
            raise AssertionError("journal is not an object")
        return decoded

    def baseline(self) -> dict[str, Any]:
        """Decode the durable baseline document."""
        path = self.environment_state_path / "baseline.json"
        decoded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(decoded, dict):
            raise AssertionError("baseline is not an object")
        return decoded

    def cli_environment(self, *, include_approval: bool = False) -> dict[str, str]:
        """Environment needed by every production CLI subprocess."""
        environment = os.environ.copy()
        environment["KIMERA_ENVIRONMENT_PROFILE"] = str(self.profile_path)
        environment.pop("KIMERA_APPROVAL", None)
        if include_approval:
            environment["KIMERA_APPROVAL"] = str(self.approval_path)
        environment[DT_AUTH_ENV] = DT_AUTH_VALUE
        environment["SSL_CERT_FILE"] = str(self.ca_file)
        return environment

    def run_kimera(
        self,
        args: list[str],
        *,
        timeout: float = 180,
        include_approval: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run the production CLI in non-interactive mode."""
        return run_argv(
            [
                self.uv,
                "run",
                "kimera",
                "--namespace",
                self.namespace,
                "--non-interactive",
                *args,
            ],
            timeout=timeout,
            check=False,
            env=self.cli_environment(include_approval=include_approval),
            cwd=self.repo_root,
        )

    def run_revert(self) -> subprocess.CompletedProcess[str]:
        """Run production guarded recovery once."""
        return self.run_kimera(["revert"], timeout=240)

    def wait_target_converged(self, timeout: float = 120) -> dict[str, Any]:
        """Wait for the target Deployment controller to converge."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            deployment = self.target_deployment()
            metadata = deployment.get("metadata", {})
            spec = deployment.get("spec", {})
            status = deployment.get("status", {})
            required = spec.get("replicas", 1)
            if (
                status.get("observedGeneration", 0) >= metadata.get("generation", 0)
                and status.get("updatedReplicas", 0) >= required
                and status.get("readyReplicas", 0) >= required
                and status.get("availableReplicas", 0) >= required
            ):
                return deployment
            time.sleep(1)
        raise AssertionError("target Deployment did not converge")

    def open_session_in_process(self) -> Any:
        """Join the run through the production in-process composition facade."""
        from kimera.container.core.k8s_client import K8sClient
        from kimera.container.environment.session_composition import EnvironmentSession

        client = K8sClient(
            namespace=self.namespace,
            kubeconfig_path=str(self.kubeconfig),
            context=self.context,
        )
        return EnvironmentSession.open(
            self.profile_path,
            kubernetes_client=client,
            admission="experiment",
        )
