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

"""Dual-run comparison harness for the TICKET migration sequence.

Runs the TICKET baseline fixtures through the legacy Python path and the Go
operator path and reports differences by field. While the operator executes
nothing, every slice reports ``unmigrated`` — which is the honest difference
report, with the legacy capture attached as the migration reference.
"""
