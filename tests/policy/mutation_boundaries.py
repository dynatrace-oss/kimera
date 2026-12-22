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

TRANSPORT_MODULES = frozenset(
    {"kimera.container.core.k8s_client", "kimera.container.core.k8s_resources"}
)


def mutation_boundary(module: str) -> str:
    if module == "kimera.container.mutation" or module.startswith("kimera.container.mutation."):
        return "typed-substrate"
    if module == "kimera.container.validation.admission":
        return "admission-seam"
    if module == "kimera.container.environment" or module.startswith(
        "kimera.container.environment."
    ):
        return "guard-infrastructure"
    if module in TRANSPORT_MODULES:
        return "client-transport"
    return "outside-substrate"
