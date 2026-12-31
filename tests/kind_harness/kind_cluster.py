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


import tempfile
from pathlib import Path

import yaml

from .process import executable, run_argv

CLUSTER_NAME = "kimera-guard-test"
PROBE_IMAGE = "wbitt/network-multitool:3.24.4"
WORKLOAD_IMAGE = PROBE_IMAGE
SENTINEL_IMAGE = "busybox:1.36"


def ensure_kind_cluster(runtime_dir: Path) -> tuple[Path, str]:
    """Reuse the throwaway kind cluster or create it when absent."""
    runtime_dir.mkdir(parents=True, exist_ok=True)
    kind = executable("kind")
    clusters = run_argv([kind, "get", "clusters"], timeout=30).stdout.splitlines()
    if CLUSTER_NAME not in clusters:
        run_argv(
            [kind, "create", "cluster", "--name", CLUSTER_NAME, "--wait", "180s"],
            timeout=360,
        )
    kubeconfig = runtime_dir / "kubeconfig"
    exported = run_argv(
        [kind, "get", "kubeconfig", "--name", CLUSTER_NAME],
        timeout=30,
    )
    kubeconfig.write_text(exported.stdout, encoding="utf-8")
    kubeconfig.chmod(0o600)
    parsed = yaml.safe_load(exported.stdout)
    context = parsed.get("current-context")
    if not isinstance(context, str) or not context:
        raise AssertionError("kind kubeconfig does not select a current context")
    _ensure_images()
    return kubeconfig, context


def _ensure_images() -> None:
    docker = executable("docker")
    kind = executable("kind")
    node = f"{CLUSTER_NAME}-control-plane"
    images = run_argv(
        [docker, "exec", node, "crictl", "images"],
        timeout=30,
        check=False,
    ).stdout
    present = _present_image_tags(images)
    for image in (WORKLOAD_IMAGE, SENTINEL_IMAGE):
        repository, tag = image.rsplit(":", 1)
        candidates = {
            repository,
            f"docker.io/{repository}",
            f"docker.io/library/{repository}",
        }
        if any((candidate, tag) in present for candidate in candidates):
            continue
        run_argv([docker, "pull", image], timeout=240)
        loaded = run_argv(
            [kind, "load", "docker-image", image, "--name", CLUSTER_NAME],
            timeout=240,
            check=False,
        )
        if loaded.returncode != 0:
            _load_image_archive(docker, kind, image)


def _present_image_tags(output: str) -> set[tuple[str, str]]:
    """Parse crictl's repository and tag columns."""
    tags = set()
    for line in output.splitlines()[1:]:
        columns = line.split()
        if len(columns) >= 2:
            tags.add((columns[0], columns[1]))
    return tags


def _load_image_archive(docker: str, kind: str, image: str) -> None:
    """Load through a platform-scoped archive for containerd-backed Docker runtimes."""
    architecture = run_argv(
        [docker, "info", "--format", "{{.Architecture}}"],
        timeout=30,
    ).stdout.strip()
    platform_architecture = {"aarch64": "arm64", "x86_64": "amd64"}.get(architecture, architecture)
    with tempfile.TemporaryDirectory(prefix="kimera-kind-image-") as directory:
        archive = Path(directory) / "image.tar"
        run_argv(
            [
                docker,
                "save",
                "--platform",
                f"linux/{platform_architecture}",
                "--output",
                str(archive),
                image,
            ],
            timeout=240,
        )
        run_argv(
            [kind, "load", "image-archive", str(archive), "--name", CLUSTER_NAME],
            timeout=240,
        )


def delete_namespaces(kubeconfig: Path, namespaces: list[str]) -> None:
    """Best-effort removal of harness namespaces."""
    kubectl = executable("kubectl")
    run_argv(
        [
            kubectl,
            "--kubeconfig",
            str(kubeconfig),
            "delete",
            "namespace",
            *namespaces,
            "--ignore-not-found=true",
            "--wait=false",
        ],
        timeout=60,
        check=False,
    )
