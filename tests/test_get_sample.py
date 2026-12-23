# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import httpx2

from src.actions.get_sample import _classify_sample, _error_detail


def test_classify_sample_preserves_legacy_pe_metadata() -> None:
    assert _classify_sample(b"MZ\x90\x00") == (".exe", "pe file")


def test_classify_sample_leaves_unknown_files_untyped() -> None:
    assert _classify_sample(b"unknown") == ("", "")


def test_get_sample_error_detail_restores_legacy_status_message() -> None:
    assert _error_detail(httpx2.Response(404)) == "The sample was not found"


def test_get_sample_error_detail_prefers_response_body() -> None:
    assert _error_detail(httpx2.Response(404, text="Vendor detail")) == "Vendor detail"
