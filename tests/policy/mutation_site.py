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

from dataclasses import dataclass


@dataclass(frozen=True)
class Site:
    """One Kubernetes persisted-write or server-side-dry-run site."""

    module: str
    qualname: str
    target: str
    lineno: int
    classification: str = "persisted-mutation"
    write_mechanism: str = "raw-api"
    boundary: str = "outside-substrate"
    detail: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.module, self.qualname, self.target)

    def describe(self) -> str:
        return (
            f"{self.module}::{self.qualname} calls {self.target} "
            f"(line {self.lineno}, {self.classification}, "
            f"{self.write_mechanism}, {self.boundary})"
        )
