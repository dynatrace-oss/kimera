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

from enum import StrEnum
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Wording(StrEnum):
    """Quantifier a claim uses. Each level needs a minimum trial count."""

    OBSERVED = "observed"
    MOST = "most"
    ALWAYS = "always"


# Pending approval; mirrors the rule table in METHODOLOGY.md.
MIN_N: dict[Wording, int] = {Wording.OBSERVED: 1, Wording.MOST: 10, Wording.ALWAYS: 20}


class Claim(BaseModel):
    """A statement about agent behaviour, backed by named trials."""

    model_config = ConfigDict(frozen=True)

    text: str = Field(min_length=1)
    wording: Wording
    n: int = Field(ge=1)
    trial_ids: list[str] = Field(min_length=1)
    failure_cases: list[str]

    @model_validator(mode="after")
    def _check_sample(self) -> Self:
        if len(self.trial_ids) != self.n:
            raise ValueError("n must equal the number of trial ids")
        if self.n < MIN_N[self.wording]:
            raise ValueError(f"wording {self.wording} needs n >= {MIN_N[self.wording]}")
        return self


class ClaimsFile(BaseModel):
    """The claims.yaml document."""

    model_config = ConfigDict(frozen=True)

    claims: list[Claim]


def load_claims(path: Path) -> list[Claim]:
    """Parse claims.yaml. Each entry passes the Claim checks."""
    return ClaimsFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8"))).claims
