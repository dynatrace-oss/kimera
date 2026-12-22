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

"""Tool logic for the Kimera MCP server, composed by ``kimera.mcp.server``."""

from collections.abc import Callable
from typing import Any

from ...container.core.k8s_client import K8sClient

GetK8s = Callable[[str, str | None], K8sClient]
"""Client factory injected by the composition root."""

RequireMutation = Callable[[str, str, int], None]
"""Mutation authorizer injected by the composition root."""

ComposeExperimentWriter = Callable[[K8sClient], Any | None]
"""Guarded experiment-writer composition injected by the composition root."""

ComposeValidationGuards = Callable[[K8sClient, str], Any | None]
"""Guarded-validation composition injected by the composition root."""
