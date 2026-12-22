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
import shlex

SUBPROCESS_FUNCS = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)
OS_SHELL_FUNCS = frozenset({"system", "popen"})
KUBECTL_WRITE_VERBS = frozenset(
    {
        "annotate",
        "apply",
        "autoscale",
        "cordon",
        "create",
        "delete",
        "drain",
        "edit",
        "expose",
        "label",
        "patch",
        "replace",
        "run",
        "scale",
        "set",
        "taint",
        "uncordon",
    }
)
KUBECTL_ROLLOUT_WRITES = frozenset({"pause", "restart", "resume", "undo"})
KUBECTL_CERTIFICATE_WRITES = frozenset({"approve", "deny"})
KUBECTL_VALUE_FLAGS = frozenset(
    {
        "--as",
        "--as-group",
        "--as-uid",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--cluster",
        "--context",
        "--kubeconfig",
        "--namespace",
        "--password",
        "--proxy-url",
        "--request-timeout",
        "--server",
        "--tls-server-name",
        "--token",
        "--user",
        "--username",
        "-n",
    }
)


def literal_token(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def literal_tokens(node: ast.expr) -> tuple[str | None, ...] | None:
    if isinstance(node, (ast.List, ast.Tuple)):
        return tuple(literal_token(item) for item in node.elts)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            return tuple(shlex.split(node.value))
        except ValueError:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = literal_tokens(node.left)
        right = literal_tokens(node.right)
        if left is not None and right is not None:
            return (*left, *right)
    return None


def kubectl_write_target(tokens: tuple[str | None, ...]) -> str | None:
    if not tokens or tokens[0] is None or _executable_name(tokens[0]) != "kubectl":
        return None
    rest = list(tokens[1:])
    while rest and rest[0] is not None and rest[0].startswith("-"):
        flag = rest.pop(0)
        if flag in KUBECTL_VALUE_FLAGS and rest:
            rest.pop(0)
    if not rest or rest[0] is None:
        return None
    verb = rest[0]
    if verb == "rollout" and len(rest) > 1 and rest[1] in KUBECTL_ROLLOUT_WRITES:
        return f"kubectl.rollout.{rest[1]}"
    if verb == "certificate" and len(rest) > 1 and rest[1] in KUBECTL_CERTIFICATE_WRITES:
        return f"kubectl.certificate.{rest[1]}"
    if verb in KUBECTL_WRITE_VERBS:
        return f"kubectl.{verb}"
    return None


def kubectl_write_classification(tokens: tuple[str | None, ...]) -> str | None:
    mode = "none"
    unknown = False
    for index, argument in enumerate(tokens):
        if argument is None:
            continue
        value: str | None = None
        if argument == "--dry-run":
            if index + 1 < len(tokens):
                value = tokens[index + 1]
                if value is None:
                    unknown = True
                    continue
            else:
                value = "none"
        elif argument.startswith("--dry-run="):
            value = argument.partition("=")[2]
        if value is None:
            continue
        if value in {"client", "none", "server"}:
            mode = value
        else:
            unknown = True
    if unknown:
        return "persisted-mutation|server-dry-run"
    if mode == "client":
        return None
    if mode == "server":
        return "server-dry-run"
    return "persisted-mutation"


def _executable_name(argument: str) -> str:
    return argument.replace("\\", "/").rsplit("/", 1)[-1]
