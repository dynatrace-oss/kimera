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


import shutil
import subprocess
from pathlib import Path


def executable(name: str) -> str:
    """Resolve one required executable."""
    resolved = shutil.which(name)
    if resolved is None:
        raise AssertionError(f"required executable is missing from PATH: {name}")
    return resolved


def run_argv(
    argv: list[str],
    *,
    timeout: float,
    check: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one fixed-argv command with captured output."""
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell, harness-local tools
        argv,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
        cwd=cwd,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            "command failed: "
            + " ".join(argv)
            + f"\nexit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result
