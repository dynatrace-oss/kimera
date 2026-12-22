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

import ast
from dataclasses import dataclass, field

from tests.policy.mutation_api_write_analysis import (
    api_factory_group,
    direct_api_group,
    dynamic_write_assignment,
)
from tests.policy.mutation_kubectl_analysis import literal_tokens


@dataclass
class _Scope:
    api_aliases: dict[str, str | None] = field(default_factory=dict)
    argv_variables: dict[str, tuple[str | None, ...] | None] = field(default_factory=dict)
    dynamic_writers: dict[str, str | None] = field(default_factory=dict)


class ScanScopes:
    """Track conservative same-file aliases used by mutation detection."""

    def __init__(self) -> None:
        self._scopes = [_Scope()]

    def push(self) -> None:
        self._scopes.append(_Scope())

    def pop(self) -> None:
        self._scopes.pop()

    def record_assignment(self, target: ast.expr, value: ast.expr) -> None:
        if not isinstance(target, ast.Name):
            return
        scope = self._scopes[-1]
        group = direct_api_group(value) or api_factory_group(value)
        tokens = literal_tokens(value)
        dynamic_verb = dynamic_write_assignment(value)
        scope.api_aliases[target.id] = group
        scope.argv_variables[target.id] = tokens
        scope.dynamic_writers[target.id] = dynamic_verb

    def extend_argv(self, name: str, extension: tuple[str | None, ...] | None) -> None:
        if extension is None:
            return
        for scope in reversed(self._scopes):
            if name in scope.argv_variables:
                current = scope.argv_variables[name]
                if current is not None:
                    scope.argv_variables[name] = (*current, *extension)
                return

    def api_alias(self, name: str) -> str | None:
        for scope in reversed(self._scopes):
            if name in scope.api_aliases:
                return scope.api_aliases[name]
        return None

    def argv(self, name: str) -> tuple[str | None, ...] | None:
        for scope in reversed(self._scopes):
            if name in scope.argv_variables:
                return scope.argv_variables[name]
        return None

    def dynamic_writer(self, name: str) -> str | None:
        for scope in reversed(self._scopes):
            if name in scope.dynamic_writers:
                return scope.dynamic_writers[name]
        return None
